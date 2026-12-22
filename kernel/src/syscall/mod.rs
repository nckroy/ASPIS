// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The system-call dispatch table (C17a; kernel specification, "The kernel
//! interface library", K28; ADR 0059, rule 2; ADR 0047, rule 3).
//!
//! A system call is `svc #N` from the kernel interface library's code,
//! where N, the SVC's 16-bit immediate, is the call's number in the private
//! ABI (`kabi::call`): `(block << 8) | op`, the block the low byte of the
//! ADR 0070 number of the interface that owns it, and op its method there.
//! The entry (`crate::sched::entry`) checks first that the `svc` lies in
//! the calling thread's mapping of the library's code
//! ([`crate::library::called_from`]), then calls [`run`] with N. A number
//! [`run`] doesn't know is an unknown-system-call fault, as is any `svc`
//! from outside the library: the fault carries the immediate.
//!
//! [`run`] reads the call's registers, K28's (`kipc::msg::regs`): x0 the
//! target capability's address, the arguments in x1 onward (up to x7),
//! and, for a call that blocks, its deadline in x7 (kernel specification,
//! "The private ABI": "the request's words follow in x1 onward; a deadline
//! is x7"). Some calls that don't block take an argument in x7:
//! pager_object/fail's last key word, cnode/mint's data and
//! untyped/retype's count. It decodes them as the C13b to C16 decoders do
//! (`crate::ipc::syscall`, `crate::vm::syscall`, `crate::vm::word`,
//! `crate::irq::syscall`, `crate::job::syscall`,
//! `crate::smmu::syscall`, `crate::framebuffer`), C70's a debugger makes
//! (`crate::vm::debug`, and the thread's in [`thread`]), and the CNode
//! invocations here ([`cnode`]). The status comes back in x0 (`kipc::msg::Status`, with
//! its delivered bit), the results in x1 onward. The registers each call
//! takes and returns are in the library's stubs
//! (`kernel-interface/src/calls.rs`), one row a call (kernel
//! specification, "The private ABI").
//!
//! **Long calls.** A call with preemption points runs under [`budget`]: at
//! a point that finds an interrupt pending it returns `Preempted`, having
//! made progress, and is made again from its `svc`
//! ([`crate::sched::entry::restart`]), which the library's stub keeps with
//! its registers unchanged. The call finds the progress it recorded in its
//! objects.
//!
//! **The restart mark** (K23-a). The entry consumes the caller's restart
//! mark before the dispatch and passes it in [`Cx`]; only
//! `thread/configure_space` reads it ([`thread::configure_space`]; module
//! docs of `crate::sched::entry`).
//!
//! **Errors.** The kernel's refusals become `kipc::msg::Status` numbers,
//! which are the typed errors' codes (K30): a capability operation's
//! through [`cap_status`], a scheduling operation's through
//! [`sched_status`], a retype's through `crate::vm::syscall`'s. The
//! library returns any status a method doesn't declare as `aspis.rpc`'s
//! `internal`. A test kernel checks every status a call returns against
//! what its methods declare, `kabi::DECLARED`, which `cargo xtask idl`
//! generates from the interfaces (`crate::testing::status`; K30).
//!
//! **The test trap** (test builds only; `crate::testing::trap`) is an
//! alias of this table: a trap number names a call here, and runs it with
//! the same registers, except for the few the trap keeps in their older
//! form and the calls only tests make.

pub mod cnode;
pub mod log;
#[cfg(aspis_test_build)]
mod log_tests;
#[cfg(aspis_test_build)]
mod path_tests;
#[cfg(aspis_test_build)]
mod regs_tests;
pub mod sched;
#[cfg(aspis_test_build)]
pub mod testkit;
#[cfg(aspis_test_build)]
mod tests;
pub mod thread;
pub mod untyped;

use crate::ipc::syscall::{self as ipc, Args};
use crate::irq::syscall as irq;
use crate::job::syscall as job;
use crate::power;
use crate::sched::entry::restart;
use crate::sched::object::{Ended, Tcb};
use crate::sched::run::{self, Stop};
use crate::smmu::syscall as device;
use crate::vm::syscall as vm;
use kabi::call::*;
use kcap::preempt::{Budget, Pending, Preempted};
use kipc::msg::Status;
use kjob::op::Want;
use kvm::mapping::MapArgs;

/// What the entry hands the dispatch besides the registers: the restart
/// mark its `svc` consumed, the target thread's object, if the caller had
/// one (K23-a; module docs).
#[derive(Clone, Copy, Debug, Default)]
pub struct Cx {
    pub mark: Option<u64>,
}

/// A capability operation's refusal as a status (K30; kernel specification, "The private ABI").
/// An untyped capability of a dying job, or inside a piece being taken
/// back, is refused before the operation with "job dying" or "busy"
/// (`crate::job::check_untyped`), so the operation's own "bad region"
/// here is an argument out of range.
pub fn cap_status(e: kcap::ops::Error) -> Status {
    use kcap::ops::Error as E;
    match e {
        E::Empty => Status::InvalidCapability,
        E::WrongKind => Status::WrongKind,
        E::MissingRight => Status::MissingRight,
        E::DestNotEmpty | E::InUse => Status::Busy,
        // A zombie, interrupt control, an ITS table, untyped memory with
        // children, or a binding: seL4's "revoke first".
        E::NotDerivable => Status::NotDerivable,
        E::Retype(_) => crate::vm::syscall::retype_status(e),
        E::SameSlot
        | E::TooDeep
        | E::InvalidData
        | E::BadType
        | E::BadRange
        | E::BadRegion
        | E::Preempted => Status::InvalidArgument,
    }
}

/// A scheduling operation's refusal as a status (K30; kernel specification, "The private ABI").
/// A preemption is never refused: the call is made again.
pub fn sched_status(e: crate::sched::Error) -> Status {
    use crate::sched::Error as E;
    match e {
        E::Cap(c) => cap_status(c),
        E::WrongKind => Status::WrongKind,
        E::MissingRight => Status::MissingRight,
        E::Busy => Status::Busy,
        E::Share(_) => Status::AtLimit,
        E::NotBound
        | E::Priority
        | E::Limits(_)
        | E::TooManyRefills
        | E::CoreOffline
        | E::NotWaiting
        | E::CallsOnly
        | E::Preempted => Status::InvalidArgument,
    }
}

/// The slot of the capability at `addr` in `t`'s capability space:
/// "invalid capability" if it doesn't resolve.
pub fn slot_at(t: Tcb, addr: u64) -> Result<kcap::SlotRef, Status> {
    ipc::lookup(t, addr).map(|(s, _)| s)
}

/// Writes x0, the status, and on "ok" x1 onward, the results (K28).
pub fn results<const N: usize>(t: Tcb, r: Result<[u64; N], Status>) {
    const { assert!(N <= 7) };
    match r {
        Ok(words) => t.with(|b| {
            b.ctx.x[1..1 + N].copy_from_slice(&words);
            b.ctx.x[0] = Status::Ok.word(false);
        }),
        Err(s) => crate::ipc::endpoint::set_status(t, s),
    }
}

/// Writes x0, the status of a call with no results: "ok", or its refusal.
pub fn status(t: Tcb, r: Result<(), Status>) {
    crate::ipc::endpoint::set_status(t, r.err().unwrap_or(Status::Ok));
}

/// The pending check of a long call: an interrupt pending, or, in a test
/// build, `crate::testing::trap::FORCE_PREEMPT`, which makes every
/// preemption point find one.
pub struct CallPending;

impl Pending for CallPending {
    fn pending(&mut self) -> bool {
        let found = forced() || crate::irq::pending();
        // The kernel's longest path ends at a preemption point (K94).
        #[cfg(aspis_test_build)]
        if !found {
            crate::testing::timing::passed_point();
        }
        found
    }
}

/// Whether a test makes every preemption point find an interrupt pending.
#[cfg(aspis_test_build)]
fn forced() -> bool {
    crate::testing::trap::FORCE_PREEMPT.load(core::sync::atomic::Ordering::Relaxed)
}

/// In production, no test forces a preemption.
#[cfg(not(aspis_test_build))]
const fn forced() -> bool {
    false
}

/// A long call's budget, with [`CallPending`].
pub fn budget() -> Budget<CallPending> {
    Budget::new(CallPending)
}

/// Makes the call again from its `svc` if a preemption point stopped it
/// (module docs).
pub fn long<T>(t: Tcb, r: Result<T, Preempted>) {
    if r.is_err() {
        restart(t);
    }
}

/// Runs the call numbered `number` for the running thread `t`, whose `svc`
/// the entry has checked, with what the entry consumed in `cx` (module
/// docs). Returns false, having done nothing, for a number it doesn't
/// know: the entry then raises the unknown-system-call fault.
pub fn run(t: Tcb, number: u16, cx: &Cx) -> bool {
    let x = t.with(|b| {
        let r = &b.ctx.x;
        [r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]]
    });
    // The first four, as the C16 decoders take them.
    let a = [x[0], x[1], x[2], x[3]];
    // K28's: x0 the capability, x1 the info word, x6 the reply object, x7
    // the deadline.
    let args = Args::of(t);
    // The status check notes the call, to check its status when it ends
    // (test builds; K30; `crate::testing::status`).
    #[cfg(aspis_test_build)]
    {
        crate::testing::status::dispatched(t, number);
        // The registers the call arrived with, for the stubs' register
        // contract test (`regs_tests`), and the mark it was handed, for
        // K23-a's (`path_tests`).
        crate::testing::trap::registers(t, number, &x, cx.mark);
    }
    // What the call must have done is checked after it, under the same hold
    // of the lock (test builds; C71; `crate::testing::post`).
    #[cfg(aspis_test_build)]
    let before = crate::testing::post::Before::of(t, number, &x);
    match number {
        // aspis.kernel.endpoint (ADR 0054).
        ENDPOINT_SEND | ENDPOINT_NB_SEND => {
            let _ = ipc::send(t, &args, number == ENDPOINT_SEND);
        }
        ENDPOINT_CALL => {
            let _ = ipc::call(t, &args);
        }
        ENDPOINT_RECV => {
            let _ = ipc::recv(t, &args);
        }
        ENDPOINT_REPLY_RECV => {
            let _ = ipc::reply_recv(t, &args);
        }
        ENDPOINT_CANCEL_BADGED_SENDS => long(t, ipc::cancel_badged_sends(t, &args, &mut budget())),
        // Minor 1.1's calls-only mark (C18; ADR 0054, rule 2).
        ENDPOINT_SET_CALLS_ONLY => status(t, ipc::set_calls_only(t, x[0])),
        ENDPOINT_CALLS_ONLY => results(t, ipc::calls_only(t, x[0]).map(|m| [u64::from(m)])),
        // aspis.kernel.reply: seL4 MCS's send on the reply object, which
        // is the target, in x0.
        REPLY_REPLY => {
            let _ = ipc::reply(
                t,
                &Args {
                    reply: x[0],
                    ..args
                },
            );
        }
        // aspis.kernel.wait_set and aspis.kernel.eventcount (ADR 0053).
        WAIT_SET_ADD => ipc::ws_add(t, x[0], x[1], x[2], x[3]),
        WAIT_SET_REMOVE => long(t, ipc::ws_remove(t, x[0], x[1], &mut budget())),
        WAIT_SET_WAIT => {
            let _ = ipc::ws_wait(t, x[0], args.deadline);
        }
        EVENTCOUNT_ADVANCE => ipc::ec_advance(t, x[0], &mut budget()),
        EVENTCOUNT_WAIT => {
            let _ = ipc::ec_wait(t, x[0], x[1], args.deadline);
        }
        EVENTCOUNT_READ => ipc::ec_read(t, x[0]),
        // aspis.kernel.thread: the calls C14 decoded, then C17a's, seL4's
        // TCB invocations (`thread`).
        THREAD_CANCEL => ipc::cancel(t, x[0]),
        THREAD_BIND_EVENTCOUNT => ipc::bind_eventcount(t, x[0], x[1]),
        THREAD_UNBIND_EVENTCOUNT => long(t, ipc::unbind_eventcount(t, x[0], &mut budget())),
        THREAD_SET_IPC_BUFFER => long(t, ipc::set_ipc_buffer(t, x[0], x[1], x[2], &mut budget())),
        THREAD_YIELD => {
            t.with(|b| b.ctx.x[0] = Ended::Done as u64);
            run::stop_current(Stop::Yield);
        }
        THREAD_CONFIGURE_SPACE => thread::configure_space(t, &x, cx),
        THREAD_SET_ENDPOINT => thread::set_endpoint(t, &x),
        THREAD_SET_PRIORITY | THREAD_SET_MCP => {
            thread::set_priority(t, &x, number == THREAD_SET_MCP)
        }
        THREAD_BIND_CONTEXT => thread::bind_context(t, x[0], x[1]),
        THREAD_UNBIND_CONTEXT => thread::unbind_context(t, &x),
        THREAD_SUSPEND => thread::suspend(t, &x, true),
        THREAD_RESUME => thread::suspend(t, &x, false),
        THREAD_READ_REGISTERS => thread::read_registers(t, &x),
        THREAD_WRITE_REGISTERS => thread::write_registers(t, &x),
        // Minor 1.1's debugger calls (C70).
        THREAD_READ_STATE => thread::read_state(t, &x),
        THREAD_READ_FP_REGISTERS => thread::read_fp_registers(t, &x),
        THREAD_WRITE_FP_REGISTERS => thread::write_fp_registers(t, &x),
        THREAD_READ_DEBUG => thread::read_debug(t, &x),
        THREAD_SET_BREAKPOINT => thread::set_breakpoint(t, &x),
        THREAD_SET_WATCHPOINT => thread::set_watchpoint(t, &x),
        THREAD_UNSET_BREAKPOINT => thread::unset_breakpoint(t, &x),
        THREAD_CONFIGURE_SINGLE_STEPPING => thread::configure_single_stepping(t, &x),
        // aspis.kernel.sched_context and sched_control: seL4 MCS's
        // SchedContext and SchedControl invocations (`sched`).
        SCHED_CONTEXT_BIND => thread::bind_context(t, x[1], x[0]),
        SCHED_CONTEXT_UNBIND => sched::unbind(t, &x, false),
        SCHED_CONTEXT_UNBIND_OBJECT => sched::unbind(t, &x, true),
        SCHED_CONTEXT_CONSUMED => sched::consumed(t, &x),
        SCHED_CONTROL_CONFIGURE => sched::configure(t, &x),
        // aspis.kernel.cnode: seL4's CNode invocations.
        CNODE_REVOKE => cnode::revoke(t, x[0], x[1], x[2]),
        CNODE_DELETE => cnode::delete(t, x[0], x[1], x[2]),
        CNODE_COPY | CNODE_MINT => cnode::copy(t, &x, number == CNODE_MINT),
        CNODE_MUTATE => cnode::mutate(t, &x),
        CNODE_MOVE => cnode::move_cap(t, &x),
        CNODE_IDENTIFY => cnode::identify(t, &x),
        // aspis.kernel.untyped: seL4's retype (`untyped`), then C15's
        // makers (ADR 0057).
        UNTYPED_RETYPE => untyped::retype(t, &x),
        UNTYPED_MAKE_MEMORY => long(t, vm::mo_create(t, x[0], x[1], x[2], &mut budget())),
        UNTYPED_MAKE_PAGER => long(
            t,
            vm::pager_create(t, x[0], x[1], x[2], x[3], x[4], x[5], &mut budget()),
        ),
        UNTYPED_MAKE_DEVICE_MEMORY => {
            long(t, vm::device_create(t, x[0], x[1], x[2], &mut budget()))
        }
        // aspis.kernel.address_space (C15). word_wait and word_wake are
        // `[static]`: x0 is the word's address.
        ADDRESS_SPACE_UNMAP => long(t, vm::unmap(t, x[0], x[1], x[2], &mut budget())),
        ADDRESS_SPACE_LIST => vm::list(t, x[0], x[1], x[2]),
        ADDRESS_SPACE_WORD_WAIT => crate::vm::word::wait(t, x[0], x[1], x[2], args.deadline),
        ADDRESS_SPACE_WORD_WAKE => crate::vm::word::wake(t, x[0], x[1], &mut budget()),
        // Minor 1.1's debugger calls (C70).
        ADDRESS_SPACE_READ_MEMORY => crate::vm::debug::read_memory(t, x[0], x[1], x[2]),
        ADDRESS_SPACE_WRITE_MEMORY => crate::vm::debug::write_memory(t, x[0], x[1], x[2]),
        // aspis.kernel.memory, and device_memory's map (ADR 0057).
        MEMORY_MAP => {
            let m = MapArgs {
                va: x[2],
                offset: x[3],
                pages: x[4],
                rights: x[5],
                timeout: x[6],
            };
            vm::map(t, x[0], x[1], &m);
        }
        MEMORY_CLONE => long(t, vm::clone(t, x[0], x[1], x[2], x[3], x[4], &mut budget())),
        MEMORY_DECOMMIT => long(t, vm::decommit(t, x[0], x[1], x[2], &mut budget())),
        MEMORY_INFO => vm::mo_info(t, x[0]),
        // aspis.kernel.pager_object (ADR 0057, rules 5 and 6).
        PAGER_OBJECT_DERIVE => vm::mo_derive(t, x[0], x[1], x[2]),
        PAGER_OBJECT_SUPPLY => long(t, vm::supply(t, x[0], x[1], x[2], x[3], &mut budget())),
        PAGER_OBJECT_FAIL => {
            let key = [x[3], x[4], x[5], x[6], x[7]];
            long(t, vm::fail(t, x[0], x[1], x[2], &key, &mut budget()));
        }
        PAGER_OBJECT_READ_AHEAD => long(t, vm::read_ahead(t, x[0], x[1], x[2], &mut budget())),
        PAGER_OBJECT_QUERY => long(t, vm::query(t, x[0], x[1], x[2], x[3], &mut budget())),
        PAGER_OBJECT_CLEAN | PAGER_OBJECT_EVICT => long(
            t,
            vm::clean_or_evict(
                t,
                number == PAGER_OBJECT_EVICT,
                x[0],
                x[1],
                x[2],
                &mut budget(),
            ),
        ),
        // aspis.kernel.job, and job_memory's methods, the same calls (ADR
        // 0058; C16).
        JOB_MAKE_CHILD => long(t, job::child(t, a, &mut budget())),
        JOB_CARVE => job::carve(t, a, x[4]),
        JOB_LEND => job::lend(t, a, x[4]),
        JOB_TAKE_BACK => long(t, job::take_back(t, a, &mut budget())),
        JOB_LIST_PIECES => job::list_pieces(t, a),
        JOB_GIVE_DEVICE => job::give_device(t, a),
        JOB_SET_LIMIT => job::set_limit(t, a),
        JOB_SET_SHARE => job::set_share(t, a, x[4]),
        JOB_SET_MEMORY_ENDPOINT => long(t, job::set_memory_endpoint(t, a, &mut budget())),
        JOB_STOP | JOB_RESUME | JOB_END => {
            let want = match number {
                JOB_STOP => Want::Stop,
                JOB_RESUME => Want::Resume,
                _ => Want::End,
            };
            long(t, job::run(t, want, x[0], &mut budget()));
        }
        JOB_LIST_THREADS => job::list_threads(t, a),
        JOB_LIST_CHILDREN => job::list_children(t, a),
        JOB_INFO => job::info(t, a),
        JOB_DERIVE_MEMORY => job::derive_memory(t, a),
        JOB_ANSWER => job::answer(t, a),
        JOB_OWNS => job::owns(t, a),
        JOB_GIVE_ROOT => long(t, job::give_root(t, a, &mut budget())),
        // aspis.kernel.interrupt_control and interrupt_handler (ADR 0055;
        // C13b).
        INTERRUPT_CONTROL_GET => irq::get(t, x[0], x[1], x[2], x[3]),
        INTERRUPT_CONTROL_MSI_ALLOC => long(
            t,
            irq::msi_alloc(t, x[0], [x[1], x[2], x[3], x[4]], &mut budget()),
        ),
        INTERRUPT_CONTROL_ITS_SETUP => long(t, irq::its_setup(t, x[0], x[1], &mut budget())),
        INTERRUPT_HANDLER_ACK => irq::ack(t, x[0]),
        INTERRUPT_HANDLER_SET_EVENTCOUNT => {
            long(t, irq::set_eventcount(t, x[0], x[1], &mut budget()))
        }
        INTERRUPT_HANDLER_CLEAR => long(t, irq::clear(t, x[0], &mut budget())),
        // aspis.kernel.log_ring (ADR 0042, rule 5).
        LOG_RING_READ => log::read(t, &x),
        LOG_RING_WAIT => log::wait(t, &x),
        LOG_RING_WRITE => log::write(t, &x),
        // aspis.kernel.boot_framebuffer (ADR 0042, rule 6; C24).
        BOOT_FRAMEBUFFER_CLAIM => crate::framebuffer::claim(t, &x),
        BOOT_FRAMEBUFFER_RETIRE => crate::framebuffer::retire(t, &x),
        BOOT_FRAMEBUFFER_STATE => crate::framebuffer::read_state(t, &x),
        BOOT_FRAMEBUFFER_INFO => crate::framebuffer::info(t, &x),
        // aspis.kernel.device (ADR 0075, rules 2 and 3; C20a).
        DEVICE_SETUP => long(t, device::setup(t, x[0], x[1], &mut budget())),
        DEVICE_MAKE_DEVICE => long(
            t,
            device::make_device(t, x[0], [x[1], x[2], x[3], x[4]], &mut budget()),
        ),
        DEVICE_NARROW => device::narrow(t, x[0], x[1], x[2], x[3]),
        DEVICE_INFO => device::info(t, x[0]),
        DEVICE_MAP => long(
            t,
            device::map(t, x[0], [x[1], x[2], x[3], x[4], x[5]], &mut budget()),
        ),
        DEVICE_UNMAP => long(t, device::unmap(t, x[0], x[1], &mut budget())),
        DEVICE_RESOLVE => device::resolve(t, x[0], x[1]),
        DEVICE_FAULTS => device::faults(t, x[0]),
        DEVICE_MSI_ALLOC => long(
            t,
            irq::device_msi_alloc(t, x[0], [x[1], x[2], x[3]], &mut budget()),
        ),
        // aspis.kernel.power (ADR 0081, rule 1; C72): neither returns here,
        // unless it is refused.
        POWER_SYSTEM_OFF => power::system_off(t, x[0], x[1]),
        POWER_SYSTEM_RESET => power::system_reset(t, x[0], x[1]),
        _ => {
            #[cfg(aspis_test_build)]
            crate::testing::status::forget(t);
            return false;
        }
    }
    // The panic report's ring hears of the call's end first, so that it
    // shows the status of a call that fails its check.
    #[cfg(aspis_test_build)]
    {
        crate::testing::status::made(t);
        before.after(t);
    }
    true
}
