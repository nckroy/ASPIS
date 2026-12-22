// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every built `[kernel]` method through the host backend: it calls its
//! interface's number, major and method, on its target (0 for a
//! `[static]` one), with its parameters as the request's words in order
//! (the deadline mapping and flattened structs included); each error its
//! ABI module declares comes back as that own error, with its IDL's
//! outcome, or failed with no retry when the delivered bit says the call
//! changed something first (`cnode/copy_table`); and `aspis.rpc` errors come back unreachable, or indeterminate
//! when the delivered bit is set (ADR 0065, rules 5 and 8).

mod common;

use aspis_kil_format::word::{DELIVERED, Error, rpc};
use aspis_rt::interfaces::{
    address_space::v1 as address_space, boot_framebuffer::v1 as boot_framebuffer,
    clock::v1 as clock, cnode::v1 as cnode, device::v1 as device,
    device_memory::v1 as device_memory, endpoint::v1 as endpoint, eventcount::v1 as eventcount,
    interrupt_control::v1 as interrupt_control, interrupt_handler::v1 as interrupt_handler,
    job::v1 as job, job_memory::v1 as job_memory, log_ring::v1 as log_ring, memory::v1 as memory,
    pager_object::v1 as pager_object, power::v1 as power, reply::v1 as reply,
    sched_context::v1 as sched_context, sched_control::v1 as sched_control, thread::v1 as thread,
    untyped::v1 as untyped, wait_set::v1 as wait_set,
};
use aspis_rt::kernel::*;
use common::{Answer, TestPage, WORD, recorder, scripted};
use idl_rt::error::{Disposition, Outcome};
use idl_rt::kernel::buffer::BUFFER_WORDS;
use idl_rt::kernel::{Bounded, Bytes, Slot};
use idl_rt::rpc::v1::errors::Error as RpcError;

const T: u64 = 0x5a5a;

fn answer(w: u64) {
    WORD.with(|c| c.set(w));
}

/// Calls `$call` (an expression made again each time) with the backend
/// answering success, each own error, and system errors (module docs).
macro_rules! sweep {
    ($seen:expr, $iface:ident :: $method:ident, $target:expr, [$($w:expr),* $(,)?], $call:expr) => {{
        use aspis_rt::abi::$iface as a;
        let what = concat!(stringify!($iface), "/", stringify!($method));
        answer(0);
        $seen.borrow_mut().clear();
        let r = $call;
        assert!(r.is_ok(), "{what}: {:?}", r.err());
        let s = $seen.borrow().last().cloned().expect("a call");
        assert_eq!(
            (s.interface, s.major, s.method, s.target),
            (a::INTERFACE, a::MAJOR, a::$method::INDEX, $target),
            "{what}"
        );
        let words: Vec<u64> = vec![$($w),*];
        assert_eq!(s.input, words, "{what}'s request words");
        assert_eq!(s.buffer, a::$method::BUFFER_IN || a::$method::BUFFER_OUT, "{what}'s buffer");
        for code in 1..64u16 {
            let errors: u64 = std::hint::black_box(a::$method::ERRORS);
            if errors & (1 << code) == 0 {
                continue;
            }
            answer(Error::own(code).word());
            let e = $call.expect_err(what);
            let app = e.app().unwrap_or_else(|| panic!("{what}: {code} isn't its own error"));
            assert_eq!(app.key().code, code, "{what}");
            assert_eq!(e.outcome, app.outcome(), "{what}");
            assert_eq!(e.disposition, app.disposition(), "{what}");
            // With the delivered bit, the call ran or changed something
            // before it ended (`cnode/copy_table`): never refused, and no
            // retry (ADR 0065, rule 5).
            answer(Error::own(code).word() | DELIVERED);
            let e = $call.expect_err(what);
            let app = e.app().unwrap_or_else(|| panic!("{what}: {code} isn't its own error"));
            assert_eq!(app.key().code, code, "{what}");
            if app.outcome() == Outcome::Refused {
                assert_eq!(e.outcome, Outcome::Failed, "{what}: delivered {code}");
                assert_eq!(e.disposition, Disposition::NONE, "{what}: delivered {code}");
            } else {
                assert_eq!(e.outcome, app.outcome(), "{what}");
                assert_eq!(e.disposition, app.disposition(), "{what}");
            }
        }
        answer(Error::rpc(rpc::DEADLINE_PASSED).word());
        let e = $call.expect_err(what);
        assert!(matches!(e.rpc(), Some(RpcError::DeadlinePassed(_))), "{what}");
        assert_eq!(e.outcome, Outcome::Unreachable, "{what}");
        answer(Error::rpc(rpc::CANCELED).word() | DELIVERED);
        let e = $call.expect_err(what);
        assert!(matches!(e.rpc(), Some(RpcError::Canceled(_))), "{what}");
        assert_eq!(e.outcome, Outcome::Indeterminate, "{what}");
        answer(Error::rpc(rpc::INTERNAL).word());
        let e = $call.expect_err(what);
        assert!(matches!(e.rpc(), Some(RpcError::Internal(_))), "{what}");
        // A word no library writes: internal, indeterminate.
        answer(1 << 40);
        let e = $call.expect_err(what);
        assert!(matches!(e.rpc(), Some(RpcError::Internal(_))), "{what}");
        assert_eq!(e.outcome, Outcome::Indeterminate, "{what}");
        answer(0);
    }};
}

fn message() -> endpoint::plain::Message {
    endpoint::plain::Message {
        label: 3,
        data: Bytes::from_slice(&[1, 2, 3]).expect("fits"),
        caps: Bounded::from_slice(&[9]).expect("fits"),
    }
}

/// The info word of [`message`]: label 3, 3 octets, 1 capability.
const INFO: u64 = 3 << 16 | 3 | 1 << 10;

#[test]
fn endpoint_and_reply() {
    let _p = TestPage::install();
    let seen = scripted();
    let ep = Endpoint::from(Slot(T));
    let m = message();
    let rx = [endpoint::plain::SlotName {
        cnode: 1,
        index: 2,
        depth: 3,
    }];
    use endpoint::Calls as _;
    sweep!(seen, endpoint_v1::send, T, [INFO, 7], ep.send(&m, Some(7)));
    sweep!(seen, endpoint_v1::nb_send, T, [INFO], ep.nb_send(&m));
    sweep!(
        seen,
        endpoint_v1::call,
        T,
        [INFO, 0],
        ep.call(&m, &rx, None)
    );
    // A deadline of 0 would mean none: it passes as 1, which has passed.
    sweep!(
        seen,
        endpoint_v1::recv,
        T,
        [0x22, 1],
        ep.recv(Slot(0x22), &[], Some(0))
    );
    sweep!(
        seen,
        endpoint_v1::reply_recv,
        T,
        [0x22, INFO, 5],
        ep.reply_recv(Slot(0x22), &m, &rx, Some(5))
    );
    sweep!(
        seen,
        endpoint_v1::cancel_badged_sends,
        T,
        [],
        ep.cancel_badged_sends()
    );
    // Minor 1.1: the calls-only mark (C18).
    sweep!(
        seen,
        endpoint_v1::set_calls_only,
        T,
        [],
        ep.set_calls_only()
    );
    sweep!(seen, endpoint_v1::calls_only, T, [], ep.calls_only());
    let rp = Reply::from(Slot(T));
    let rm = reply::plain::Message {
        label: 3,
        data: Bytes::from_slice(&[1, 2, 3]).expect("fits"),
        caps: Bounded::from_slice(&[9]).expect("fits"),
    };
    sweep!(
        seen,
        reply_v1::reply,
        T,
        [INFO],
        reply::Calls::reply(&rp, &rm)
    );
}

#[test]
fn wait_sets_and_eventcounts() {
    let seen = scripted();
    let ws = WaitSet::from(Slot(T));
    use wait_set::Calls as _;
    sweep!(seen, wait_set_v1::add, T, [1, 2, 3], ws.add(1, Slot(2), 3));
    sweep!(seen, wait_set_v1::remove, T, [4], ws.remove(4));
    sweep!(seen, wait_set_v1::wait, T, [0], ws.wait(None));
    let ec = Eventcount::from(Slot(T));
    sweep!(
        seen,
        eventcount_v1::advance,
        T,
        [],
        eventcount::Calls::advance(&ec)
    );
    sweep!(
        seen,
        eventcount_v1::wait,
        T,
        [5, 6],
        eventcount::Calls::wait(&ec, 5, Some(6))
    );
    sweep!(
        seen,
        eventcount_v1::read,
        T,
        [],
        eventcount::Calls::read(&ec)
    );
}

#[test]
fn threads_and_scheduling() {
    let _p = TestPage::install();
    let seen = scripted();
    let t = Thread::from(Slot(T));
    use thread::Calls as _;
    sweep!(seen, thread_v1::cancel, T, [], t.cancel());
    sweep!(
        seen,
        thread_v1::bind_eventcount,
        T,
        [2],
        t.bind_eventcount(Slot(2))
    );
    sweep!(
        seen,
        thread_v1::unbind_eventcount,
        T,
        [],
        t.unbind_eventcount()
    );
    sweep!(
        seen,
        thread_v1::set_ipc_buffer,
        T,
        [3, 0x1000],
        t.set_ipc_buffer(Some(Slot(3)), 0x1000)
    );
    sweep!(seen, thread_v1::r#yield, 0, [], Thread::r#yield());
    sweep!(
        seen,
        thread_v1::configure_space,
        T,
        [1, 2],
        t.configure_space(Slot(1), Slot(2))
    );
    sweep!(
        seen,
        thread_v1::set_endpoint,
        T,
        [1, 0],
        t.set_endpoint(thread::types::EndpointRole(1), None)
    );
    sweep!(
        seen,
        thread_v1::set_priority,
        T,
        [4, 9],
        t.set_priority(Slot(4), 9)
    );
    sweep!(seen, thread_v1::set_mcp, T, [4, 8], t.set_mcp(Slot(4), 8));
    sweep!(
        seen,
        thread_v1::bind_context,
        T,
        [5],
        t.bind_context(Slot(5))
    );
    sweep!(seen, thread_v1::unbind_context, T, [], t.unbind_context());
    sweep!(seen, thread_v1::suspend, T, [], t.suspend());
    sweep!(seen, thread_v1::resume, T, [], t.resume());
    sweep!(seen, thread_v1::read_registers, T, [], t.read_registers());
    let regs = thread::plain::Registers::default();
    sweep!(
        seen,
        thread_v1::write_registers,
        T,
        [],
        t.write_registers(&regs)
    );
    // Minor 1.1: the debugger's calls (C70).
    sweep!(seen, thread_v1::read_state, T, [], t.read_state());
    sweep!(
        seen,
        thread_v1::read_fp_registers,
        T,
        [],
        t.read_fp_registers()
    );
    let fp = thread::plain::FpRegisters::default();
    sweep!(
        seen,
        thread_v1::write_fp_registers,
        T,
        [],
        t.write_fp_registers(&fp)
    );
    sweep!(seen, thread_v1::read_debug, T, [], t.read_debug());
    sweep!(
        seen,
        thread_v1::set_breakpoint,
        T,
        [1, 0x4000],
        t.set_breakpoint(1, 0x4000)
    );
    sweep!(
        seen,
        thread_v1::set_watchpoint,
        T,
        [2, 0x4008, 4, 3],
        t.set_watchpoint(2, 0x4008, 4, thread::types::WatchAccess::BOTH)
    );
    sweep!(
        seen,
        thread_v1::unset_breakpoint,
        T,
        [2, 1],
        t.unset_breakpoint(thread::types::DebugKind::WATCHPOINT, 1)
    );
    sweep!(
        seen,
        thread_v1::configure_single_stepping,
        T,
        [5],
        t.configure_single_stepping(5)
    );

    let sc = SchedContext::from(Slot(T));
    use sched_context::Calls as _;
    sweep!(seen, sched_context_v1::bind, T, [1], sc.bind(Slot(1)));
    sweep!(seen, sched_context_v1::unbind, T, [], sc.unbind());
    sweep!(
        seen,
        sched_context_v1::unbind_object,
        T,
        [2],
        sc.unbind_object(Slot(2))
    );
    sweep!(seen, sched_context_v1::consumed, T, [], sc.consumed());
    let ctl = SchedControl::from(Slot(T));
    sweep!(
        seen,
        sched_control_v1::configure,
        T,
        [1, 2, 3, 4, 5, 6],
        sched_control::Calls::configure(&ctl, Slot(1), 2, 3, 4, 5, 6)
    );
}

#[test]
fn cnodes_and_untyped() {
    let _p = TestPage::install();
    let seen = scripted();
    let c = CNode::from(Slot(T));
    let src = cnode::plain::SlotName {
        cnode: 3,
        index: 4,
        depth: 5,
    };
    use cnode::Calls as _;
    sweep!(seen, cnode_v1::revoke, T, [1, 2], c.revoke(1, 2));
    sweep!(seen, cnode_v1::delete, T, [1, 2], c.delete(1, 2));
    sweep!(
        seen,
        cnode_v1::copy,
        T,
        [1, 2, 3, 4, 5, 6],
        c.copy(1, 2, src, cnode::types::Rights(6))
    );
    sweep!(
        seen,
        cnode_v1::mint,
        T,
        [1, 2, 3, 4, 5, 6, 7],
        c.mint(1, 2, src, cnode::types::Rights(6), 7)
    );
    sweep!(
        seen,
        cnode_v1::mutate,
        T,
        [1, 2, 3, 4, 5, 7],
        c.mutate(1, 2, src, 7)
    );
    sweep!(
        seen,
        cnode_v1::r#move,
        T,
        [1, 2, 3, 4, 5],
        c.r#move(1, 2, src)
    );
    sweep!(seen, cnode_v1::identify, T, [1, 2], c.identify(1, 2));
    let layout = [cnode::plain::CnodeLayout {
        address: 0,
        depth: 0,
        radix: 4,
        guard_size: 0,
        guard: 0,
    }];
    sweep!(
        seen,
        cnode_v1::copy_table,
        T,
        [1, 2, 3, 4, 5, 1, 9],
        c.copy_table(Slot(1), Slot(2), src, &layout, cnode::types::CopyMode(1), 9)
    );

    let u = Untyped::from(Slot(T));
    use untyped::Calls as _;
    sweep!(
        seen,
        untyped_v1::retype,
        T,
        [0x0104, 10, 3, 4, 5, 6, 7],
        u.retype(untyped::types::Kind(0x0104), 10, Slot(3), 4, 5, 6, 7)
    );
    sweep!(
        seen,
        untyped_v1::make_memory,
        T,
        [1, 2],
        u.make_memory(1, 2)
    );
    sweep!(
        seen,
        untyped_v1::make_pager,
        T,
        [1, 2, 3, 4, 5],
        u.make_pager(Slot(1), 2, 3, untyped::types::PagerFlags(4), 5)
    );
    sweep!(
        seen,
        untyped_v1::make_device_memory,
        T,
        [12, 2],
        u.make_device_memory(12, 2)
    );
}

#[test]
fn spaces_and_memory() {
    let _p = TestPage::install();
    let seen = scripted();
    let s = AddressSpace::from(Slot(T));
    use address_space::Calls as _;
    sweep!(seen, address_space_v1::unmap, T, [1, 2], s.unmap(1, 2));
    sweep!(seen, address_space_v1::list, T, [1, 2], s.list(1, 2));
    sweep!(
        seen,
        address_space_v1::word_wait,
        0,
        [0x1000, 8, 3, 4],
        AddressSpace::word_wait(0x1000, 8, 3, Some(4))
    );
    sweep!(
        seen,
        address_space_v1::word_wake,
        0,
        [0x1000, 2],
        AddressSpace::word_wake(0x1000, 2)
    );
    // Minor 1.1: a debugger's reads and writes (C70).
    sweep!(
        seen,
        address_space_v1::read_memory,
        T,
        [0x1000, 16],
        s.read_memory(0x1000, 16)
    );
    sweep!(
        seen,
        address_space_v1::write_memory,
        T,
        [0x1000, 3],
        s.write_memory(0x1000, &[1, 2, 3], Some(Slot(3)))
    );

    let m = Memory::from(Slot(T));
    use memory::Calls as _;
    sweep!(
        seen,
        memory_v1::map,
        T,
        [1, 2, 3, 4, 5, 6],
        m.map(Slot(1), 2, 3, 4, memory::types::MapRights(5), 6)
    );
    sweep!(
        seen,
        memory_v1::clone,
        T,
        [1, 2, 3, 4],
        memory::Calls::clone(&m, Slot(1), 2, 3, 4)
    );
    sweep!(seen, memory_v1::decommit, T, [1, 2], m.decommit(1, 2));
    sweep!(seen, memory_v1::info, T, [], m.info());

    let d = DeviceMemory::from(Slot(T));
    sweep!(
        seen,
        device_memory_v1::map,
        T,
        [1, 2, 3, 4, 5, 6],
        device_memory::Calls::map(&d, Slot(1), 2, 3, 4, device_memory::types::MapRights(5), 6)
    );

    let p = PagerObject::from(Slot(T));
    use pager_object::Calls as _;
    sweep!(
        seen,
        pager_object_v1::derive,
        T,
        [1, 2],
        p.derive(1, pager_object::types::Rights(2))
    );
    sweep!(
        seen,
        pager_object_v1::supply,
        T,
        [1, 2, 3],
        p.supply(1, 2, 3)
    );
    let key = pager_object::plain::FailKey {
        w0: 3,
        w1: 4,
        w2: 5,
        w3: 6,
        w4: 7,
    };
    sweep!(
        seen,
        pager_object_v1::fail,
        T,
        [1, 2, 3, 4, 5, 6, 7],
        p.fail(1, 2, key)
    );
    sweep!(
        seen,
        pager_object_v1::read_ahead,
        T,
        [1, 2],
        p.read_ahead(1, 2)
    );
    sweep!(
        seen,
        pager_object_v1::query,
        T,
        [1, 2, 3],
        p.query(1, 2, pager_object::types::QueryFlags(3))
    );
    sweep!(seen, pager_object_v1::clean, T, [1, 2], p.clean(1, 2));
    sweep!(seen, pager_object_v1::evict, T, [1, 2], p.evict(1, 2));
    sweep!(seen, pager_object_v1::info, T, [], p.info());
}

#[test]
fn jobs() {
    let _p = TestPage::install();
    let seen = scripted();
    let j = Job::from(Slot(T));
    let unit = job::types::Unit(2);
    use job::Calls as _;
    sweep!(
        seen,
        job_v1::make_child,
        T,
        [1, 2, 3],
        j.make_child(Slot(1), 2, 3)
    );
    sweep!(
        seen,
        job_v1::carve,
        T,
        [1, 2, 3, 4],
        j.carve(Slot(1), unit, 3, 4)
    );
    sweep!(
        seen,
        job_v1::lend,
        T,
        [1, 2, 3, 4],
        j.lend(Slot(1), unit, 3, 4)
    );
    sweep!(seen, job_v1::take_back, T, [2, 5], j.take_back(unit, 5));
    sweep!(seen, job_v1::list_pieces, T, [1], j.list_pieces(1));
    sweep!(
        seen,
        job_v1::give_device,
        T,
        [1, 2],
        j.give_device(Slot(1), 2)
    );
    sweep!(seen, job_v1::set_limit, T, [1, 2], j.set_limit(Slot(1), 2));
    sweep!(
        seen,
        job_v1::set_share,
        T,
        [1, 2, 3, 4],
        j.set_share(Slot(1), 2, 3, 4)
    );
    sweep!(
        seen,
        job_v1::set_memory_endpoint,
        T,
        [5],
        j.set_memory_endpoint(Some(Slot(5)))
    );
    sweep!(seen, job_v1::stop, T, [], j.stop());
    sweep!(seen, job_v1::resume, T, [], j.resume());
    sweep!(seen, job_v1::end, T, [], j.end());
    sweep!(
        seen,
        job_v1::list_threads,
        T,
        [1, 2, 3],
        j.list_threads(1, 2, 3, &[7, 8])
    );
    sweep!(
        seen,
        job_v1::list_children,
        T,
        [1, 2],
        j.list_children(1, 2, &[])
    );
    sweep!(seen, job_v1::info, T, [], j.info());
    sweep!(seen, job_v1::derive_memory, T, [1], j.derive_memory(1));
    sweep!(
        seen,
        job_v1::answer,
        T,
        [1, 2],
        j.answer(1, job::types::Answer(2))
    );
    sweep!(seen, job_v1::owns, T, [1], j.owns(Slot(1)));
    sweep!(seen, job_v1::give_root, T, [1], j.give_root(Slot(1)));
    sweep!(
        seen,
        job_v1::lend_memory,
        T,
        [1, 2, 3, 4],
        j.lend_memory(Slot(1), unit, 3, 4)
    );

    let jm = JobMemory::from(Slot(T));
    let unit = job_memory::types::Unit(2);
    use job_memory::Calls as _;
    sweep!(
        seen,
        job_memory_v1::lend,
        T,
        [1, 2, 3, 4],
        jm.lend(Slot(1), unit, 3, 4)
    );
    sweep!(
        seen,
        job_memory_v1::lend_memory,
        T,
        [1, 2, 3, 4],
        jm.lend_memory(Slot(1), unit, 3, 4)
    );
    sweep!(
        seen,
        job_memory_v1::take_back,
        T,
        [2, 5],
        jm.take_back(unit, 5)
    );
    sweep!(seen, job_memory_v1::list_pieces, T, [1], jm.list_pieces(1));
    sweep!(seen, job_memory_v1::info, T, [], jm.info());
    sweep!(
        seen,
        job_memory_v1::answer,
        T,
        [1, 2],
        jm.answer(1, job_memory::types::Answer(2))
    );
    sweep!(
        seen,
        job_memory_v1::give_root,
        T,
        [1],
        jm.give_root(Slot(1))
    );
}

#[test]
fn devices() {
    let _p = TestPage::install();
    let seen = scripted();
    let d = Device::from(Slot(T));
    use device::Calls as _;
    sweep!(seen, device_v1::setup, T, [1], d.setup(Slot(1)));
    sweep!(
        seen,
        device_v1::make_device,
        T,
        [1, 2, 3, 4],
        d.make_device(1, Slot(2), 3, 4)
    );
    sweep!(seen, device_v1::narrow, T, [1, 2, 3], d.narrow(1, 2, 3));
    sweep!(seen, device_v1::info, T, [], d.info());
    sweep!(
        seen,
        device_v1::map,
        T,
        [1, 2, 3, 4, 3],
        d.map(Slot(1), 2, 3, 4, device::types::Access(3))
    );
    sweep!(seen, device_v1::unmap, T, [1], d.unmap(1));
    sweep!(seen, device_v1::resolve, T, [1], d.resolve(1));
    sweep!(seen, device_v1::faults, T, [], d.faults());
    sweep!(
        seen,
        device_v1::msi_alloc,
        T,
        [1, 2, 3],
        d.msi_alloc(1, Some(Slot(2)), 3)
    );
    sweep!(
        seen,
        device_v1::msi_alloc,
        T,
        [1, 0, 3],
        d.msi_alloc(1, None, 3)
    );
}

#[test]
fn power_control() {
    let _p = TestPage::install();
    let seen = scripted();
    let p = Power::from(Slot(T));
    use power::Calls as _;
    sweep!(seen, power_v1::system_off, T, [7], p.system_off(7));
    sweep!(
        seen,
        power_v1::system_reset,
        T,
        [0xffff_ffff],
        p.system_reset(u32::MAX)
    );
}

#[test]
fn interrupts_log_framebuffer_and_clock() {
    let p = TestPage::install();
    let seen = scripted();
    let ic = InterruptControl::from(Slot(T));
    use interrupt_control::Calls as _;
    sweep!(
        seen,
        interrupt_control_v1::get,
        T,
        [32, 1, 2],
        ic.get(32, 1, 2)
    );
    sweep!(
        seen,
        interrupt_control_v1::msi_alloc,
        T,
        [1, 2, 0, 4],
        ic.msi_alloc(1, 2, None, 4)
    );
    sweep!(
        seen,
        interrupt_control_v1::its_setup,
        T,
        [1],
        ic.its_setup(Slot(1))
    );
    let h = InterruptHandler::from(Slot(T));
    use interrupt_handler::Calls as _;
    sweep!(seen, interrupt_handler_v1::ack, T, [], h.ack());
    sweep!(
        seen,
        interrupt_handler_v1::set_eventcount,
        T,
        [1],
        h.set_eventcount(Slot(1))
    );
    sweep!(seen, interrupt_handler_v1::clear, T, [], h.clear());
    let r = LogRing::from(Slot(T));
    sweep!(
        seen,
        log_ring_v1::wait,
        T,
        [1, 0],
        log_ring::Calls::wait(&r, 1, None)
    );
    // Minor 1.1: a record of the holder's, its text in the buffer (C19a).
    sweep!(
        seen,
        log_ring_v1::write,
        T,
        [2],
        log_ring::Calls::write(&r, log_ring::types::Level::NOTICE, "ready")
    );
    let f = BootFramebuffer::from(Slot(T));
    use boot_framebuffer::Calls as _;
    // claim's result is read from the buffer, which holds the text above.
    p.page().write(BUFFER_WORDS, &[0; 11 * 8]);
    sweep!(seen, boot_framebuffer_v1::claim, T, [], f.claim());
    sweep!(seen, boot_framebuffer_v1::retire, T, [], f.retire());
    sweep!(seen, boot_framebuffer_v1::state, T, [], f.state());
    sweep!(seen, boot_framebuffer_v1::info, T, [], f.info());
    use clock::Calls as _;
    sweep!(seen, clock_v1::now, 0, [], Clock::now());
    sweep!(seen, clock_v1::frequency, 0, [], Clock::frequency());
    sweep!(seen, clock_v1::to_counts, 0, [5], Clock::to_counts(5));
    sweep!(seen, clock_v1::to_nanos, 0, [6], Clock::to_nanos(6));
    sweep!(
        seen,
        clock_v1::deadline_after,
        0,
        [7],
        Clock::deadline_after(7)
    );
}

/// Results come back from their words, and an error's detail from the
/// words the method carries for it (`its_setup`'s `need_bits`; K38). A
/// result word past its type's width doesn't decode: `internal`,
/// indeterminate, since the call ran.
#[test]
fn results_and_detail_words() {
    let _seen = recorder(|s| match (s.interface, s.method) {
        (0x010d, 2) => Answer {
            word: 0,
            output: vec![0xfeed, 7, 3],
        },
        (0x010d, 3) => Answer {
            word: Error::own(7).word(),
            output: vec![if s.input[0] == 1 { 9 } else { 0 }],
        },
        (0x0115, 1) => Answer {
            word: Error::own(7).word(),
            output: vec![23],
        },
        (0x0115, 4) => Answer {
            word: 0,
            output: vec![1, 8, 15, 0],
        },
        // A reason the interface doesn't name stays readable.
        (0x0115, 8) => Answer {
            word: 0,
            output: vec![2, 0x5000, if s.target == T { 0x13 } else { 0xe1 }, 1],
        },
        (0x0107, 7) => Answer {
            word: 0,
            output: vec![if s.input[0] == 1 { 0x5678 } else { 1 << 40 }, 3],
        },
        _ => Answer {
            word: 0,
            output: vec![0x1234_5678],
        },
    });
    let ic = InterruptControl::from(Slot(T));
    use interrupt_control::Calls as _;
    let r = ic.msi_alloc(1, 2, Some(Slot(3)), 4).expect("ok");
    assert_eq!((r.doorbell, r.data, r.handlers), (0xfeed, 7, 3));
    for (memory, need) in [(1, Some(9)), (2, None)] {
        let e = ic.its_setup(Slot(memory)).expect_err("need_bits");
        match e.app() {
            Some(interrupt_control::errors::Error::InvalidArgument(d)) => {
                assert_eq!(d.need_bits, need)
            }
            other => panic!("{other:?}"),
        }
    }
    let d = Device::from(Slot(T));
    let e = device::Calls::setup(&d, Slot(1)).expect_err("need_bits");
    assert!(
        matches!(e.app(), Some(device::errors::Error::InvalidArgument(d)) if d.need_bits == Some(23))
    );
    let i = device::Calls::info(&d).expect("ok");
    assert_eq!(
        (i.control, i.first, i.last, i.translated),
        (true, 8, 15, false)
    );
    let f = device::Calls::faults(&d).expect("ok");
    assert_eq!((f.count, f.address, f.write), (2, 0x5000, true));
    assert_eq!(f.reason, device::types::FaultReason::PERMISSION);
    let f = device::Calls::faults(&Device::from(Slot(T + 1))).expect("ok");
    assert_eq!(f.reason, device::types::FaultReason(0xe1));
    let c = CNode::from(Slot(T));
    let id = cnode::Calls::identify(&c, 1, 2).expect("ok");
    assert_eq!(id.kind, cnode::types::Kind(0x5678));
    assert_eq!(id.rights, cnode::types::Rights(3));
    let e = cnode::Calls::identify(&c, 2, 2).expect_err("a kind past u16");
    assert!(matches!(e.rpc(), Some(RpcError::Internal(_))));
    assert_eq!(e.outcome, Outcome::Indeterminate);
    let used = sched_context::Calls::consumed(&SchedContext::from(Slot(T))).expect("ok");
    assert_eq!(used, 0x1234_5678);
    assert_eq!(<Clock as clock::Calls>::now().expect("ok"), 0x1234_5678);
}

/// The console's state comes back from the IPC buffer, a word a field in
/// the interface's order, and the framebuffer's shape from registers. A
/// value past a field's type doesn't decode.
#[test]
fn the_boot_framebuffers_results() {
    use boot_framebuffer::{Calls as _, plain, types::PixelFormat};
    let p = TestPage::install();
    let _seen = recorder(|_| Answer {
        word: 0,
        output: vec![1280, 800, 1290, 1, 0x800, 0x40_0000],
    });
    let words = [0x1_0000_0008u64, 2, 106, 33, 7, 5, 32, 12, 24, 2, 1];
    for (i, w) in words.iter().enumerate() {
        p.page().write_word(BUFFER_WORDS + 8 * i, *w);
    }
    let f = BootFramebuffer::from(Slot(T));
    assert_eq!(
        f.claim().expect("ok"),
        plain::Console {
            position: 0x1_0000_0008,
            line: 2,
            columns: 106,
            rows: 33,
            first_row: 7,
            cursor_column: 5,
            cursor_row: 32,
            cell_width: 12,
            cell_height: 24,
            level: 2,
            on_screen: true,
        }
    );
    let i = f.info().expect("ok");
    assert_eq!((i.width, i.height, i.stride), (1280, 800, 1290));
    assert_eq!(
        (i.format, i.offset, i.octets),
        (PixelFormat::BGRX8888, 0x800, 0x40_0000)
    );
    for (at, bad) in [(1, 1 << 32), (9, 256), (10, 2)] {
        p.page().write_word(BUFFER_WORDS + 8 * at, bad);
        let e = f.claim().expect_err("a word past its field's type");
        assert!(matches!(e.rpc(), Some(RpcError::Internal(_))), "{at}");
        p.page().write_word(BUFFER_WORDS + 8 * at, words[at]);
    }
    assert!(f.claim().is_ok());
}

/// A thread with no IPC buffer can't make a call that uses it: `internal`,
/// unreachable, with no call made. Other calls need none.
#[test]
fn a_call_that_needs_the_buffer_needs_one() {
    let seen = scripted();
    let ep = Endpoint::from(Slot(T));
    let e = endpoint::Calls::nb_send(&ep, &message()).expect_err("no buffer");
    assert!(matches!(e.rpc(), Some(RpcError::Internal(_))));
    assert_eq!(e.outcome, Outcome::Unreachable);
    assert!(seen.borrow().is_empty());
    let ec = Eventcount::from(Slot(T));
    assert!(eventcount::Calls::advance(&ec).is_ok());
}

/// With no backend, a host call is `internal`.
#[test]
fn no_backend_is_internal() {
    aspis_rt::host::clear_backend();
    let e = eventcount::Calls::read(&Eventcount::from(Slot(T))).expect_err("no backend");
    assert!(matches!(e.rpc(), Some(RpcError::Internal(_))));
}
