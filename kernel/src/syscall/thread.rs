// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread calls C17a and C70 add (`aspis.kernel.thread`; seL4's TCB
//! invocations, ADR 0047, rule 2; ADR 0051, rules 1 and 2; ADR 0061, rule
//! 3; kernel specification, "Threads and scheduling" and "Rights by object
//! type"), over `crate::sched::thread`'s operations.
//!
//! x0 is the thread's capability address. Every call needs its write
//! right, but the reads, `read_registers` and minor 1.1's `read_state`,
//! `read_fp_registers` and `read_debug`, which need read. The other capabilities
//! are named by their addresses in the caller's space, an optional one by
//! 0 for none.
//!
//! - `configure_space`: x1 the root CNode, x2 the address space. Long, and
//!   made again from its `svc` with the restart mark (K23-a;
//!   [`configure_space`]).
//! - `set_endpoint`: x1 the role, 0 fault and 1 timeout; x2 the endpoint,
//!   or 0 to unset it. Long.
//! - `set_priority` and `set_mcp`: x1 an authority thread, any rights, x2
//!   the value, at most 255.
//! - `bind_context`: x1 the scheduling context; `unbind_context`.
//!   `sched_context/bind` is the same call with its operands swapped.
//! - `suspend` and `resume`.
//! - `read_registers` and `write_registers`: 35 words in the caller's IPC
//!   buffer, from its buffer words on (`kipc::msg::buffer::BUFFER_WORDS`),
//!   where listings write theirs: x0 to x30, `SP_EL0`, the PC, `SPSR_EL1`
//!   (its condition flags only) and `TPIDR_EL0`, in the layout of the
//!   interface's `registers` struct. A caller with no IPC buffer is refused
//!   "invalid argument", and so is a write whose `SPSR_EL1` word sets a bit
//!   outside NZCV, so a write and a read give back the same words. A thread that writes its own registers sees the
//!   call's status in x0 afterwards.
//!
//! Minor 1.1's debugger calls (C70; ADR 0061, rule 3; kernel specification,
//! "Debugger access to threads and memory", K70):
//!
//! - `read_state`: x1 to x6 the `thread_state` struct's fields, flattened:
//!   suspended, job-stopped, the wait as a job's thread listing reports it,
//!   the core, the fault (0 none, 1 queued, 2 delivered), and stepping.
//!   Needs the read right.
//! - `read_fp_registers` and `write_fp_registers`: 66 words in the IPC
//!   buffer, as the register calls: `v0` to `v31`, each its low word then
//!   its high one, then `FPSR` and `FPCR`. Read needs the read right, write
//!   the write right. A write whose `FPSR` or `FPCR` word sets a bit above
//!   the register's 32 is "invalid argument"; within them, any value is
//!   taken, as Linux's `fpr_set` takes it.
//! - `read_debug`: 64 words in the IPC buffer, the `debug_state` struct:
//!   the breakpoint and watchpoint counts, the step interval, the steps
//!   left, then ten `debug_slot`s of six words each (kind, number,
//!   enabled, address, size, access): breakpoints 0 to 5, then watchpoints
//!   0 to 3. A slot not enabled is its kind and number with zeros. Needs
//!   the read right. Both layouts are `aspis_kdebug::layout`'s, which the
//!   interfaces' host tests check against the generated codecs.
//! - `set_breakpoint` (x1 the number, x2 the address), `set_watchpoint`
//!   (x1 the number, x2 the address, x3 the size, x4 the access),
//!   `unset_breakpoint` (x1 the kind, x2 the number) and
//!   `configure_single_stepping` (x1 the instructions between faults, 0
//!   for none), over `crate::debug::hw`. Each needs the write right. A
//!   number, size, access or kind word above 255 is refused as a value
//!   past its range is, "invalid argument", after the capability.
//!
//! The calls with their words in registers check the capability and its
//! right before their arguments. The buffer calls check as
//! `read_registers` and `write_registers` do: the slot, then the caller's
//! IPC buffer, then the words in it (`write_fp_registers`' `FPSR` and
//! `FPCR`), then the thread and its right (kernel specification, "Debugger
//! access to threads and memory").

use super::{Cx, budget, results, sched_status, slot_at, status};
use crate::ipc::endpoint::set_status;
use crate::sched::entry::{restart, restart_for};
use crate::sched::object::{Tcb, UserContext, flag};
use crate::sched::{Error, thread as th};
use kcap::cap::Binding;
use kcap::rights::Rights;
use kipc::msg::{self, Status};

use crate::debug::hw;
use crate::sched::object::FpState;
use aspis_kdebug::layout;

/// The words `read_registers` and `write_registers` move.
pub const REGISTER_WORDS: u64 = 35;

const _: () = assert!(
    msg::buffer::BUFFER_WORDS + REGISTER_WORDS * msg::WORD <= msg::buffer::USER_DATA,
    "the registers fit the message area"
);

/// A call's result: a refusal before the operation, such as a lookup's,
/// or the operation's own result.
type Op = Result<Result<(), Error>, Status>;

/// Ends a call with its result.
fn ended(t: Tcb, r: Op) {
    status(t, r.and_then(|r| r.map_err(sched_status)));
}

/// Ends a long call with its result, or makes it again from its `svc` if
/// a preemption point stopped it.
fn ended_long(t: Tcb, r: Op) {
    match r {
        Ok(Err(Error::Preempted)) => restart(t),
        r => ended(t, r),
    }
}

/// `thread/configure_space` (0x0406): sets the thread's root CNode and
/// address space, slots 1 and 2, deleting the old ones under the call's
/// budget (`crate::sched::thread::configure_space_with`).
///
/// **The restart mark** (K23-a). The call is the same call made again
/// when the mark its `svc` consumed (`cx`) names the thread x0 resolves
/// to, and that thread is still marked half configured
/// ([`flag::CONFIGURING`]) by this caller (`SchedState::configuring_by`).
/// Otherwise it is a first attempt, whose checks all come before any
/// change: so a stale mark, one whose target another caller finished
/// configuring, even if a third configuration then left it half done
/// again, or a thread made at a destroyed one's address, never skips
/// them. Stopped at a preemption point, the call
/// marks its caller and the target ([`restart_for`]), and is made again
/// from its `svc`; ended with a result, ok or a refusal, it clears the
/// target's mark, whoever made it, through a capability with the write
/// right. A restart looks every capability up
/// again, and ends with the lookup's error if the deletion took one away,
/// as seL4's re-decode does.
pub fn configure_space(t: Tcb, x: &[u64; 8], cx: &Cx) {
    let thread = match slot_at(t, x[0]) {
        Ok(s) => s,
        Err(s) => return set_status(t, s),
    };
    // The thread x0 names, if the capability may configure it: only such
    // a call marks it, or clears its mark.
    let target = th::thread_of(thread, Rights::WRITE).ok();
    let r: Op = (|| {
        let cnode = slot_at(t, x[1])?;
        let space = slot_at(t, x[2])?;
        let again = matches!((cx.mark, target),
            (Some(m), Some(g)) if m == g.0
                && g.has(flag::CONFIGURING)
                && g.state().configuring_by == t.0);
        Ok(th::configure_space_with(
            thread,
            cnode,
            space,
            again,
            &mut budget(),
        ))
    })();
    match (r, target) {
        (Ok(Err(Error::Preempted)), Some(g)) => restart_for(t, g),
        // Only a thread's configuration reaches a preemption point.
        (Ok(Err(Error::Preempted)), None) => restart(t),
        (r, g) => {
            if let Some(g) = g {
                g.update(|s| {
                    s.flags &= !flag::CONFIGURING;
                    s.configuring_by = 0;
                });
            }
            ended(t, r);
        }
    }
}

/// `thread/set_endpoint` (0x0407): sets or unsets the thread's fault or
/// timeout endpoint (kernel specification, "Fault delivery"). Long:
/// deleting the old copy may stop at a preemption point, and the call is
/// made again from its `svc`, finding the slot empty or the deletion
/// further on.
pub fn set_endpoint(t: Tcb, x: &[u64; 8]) {
    let r: Op = (|| {
        let thread = slot_at(t, x[0])?;
        let role = match x[1] {
            0 => Binding::FaultEndpoint,
            1 => Binding::TimeoutEndpoint,
            _ => return Err(Status::InvalidArgument),
        };
        let ep = match x[2] {
            0 => None,
            a => Some(slot_at(t, a)?),
        };
        Ok(th::set_endpoint_with(thread, role, ep, &mut budget()))
    })();
    ended_long(t, r);
}

/// `thread/set_priority` (0x0408), and with `mcp`, `thread/set_mcp`
/// (0x0409): checked against the authority thread's maximum controlled
/// priority, as seL4's `checkPrio` (ADR 0051, rule 2).
pub fn set_priority(t: Tcb, x: &[u64; 8], mcp: bool) {
    let r: Op = (|| {
        let thread = slot_at(t, x[0])?;
        let auth = slot_at(t, x[1])?;
        let p = u8::try_from(x[2]).map_err(|_| Status::InvalidArgument)?;
        Ok(if mcp {
            th::set_mcp(thread, auth, p)
        } else {
            th::set_priority(thread, auth, p)
        })
    })();
    ended(t, r);
}

/// `thread/bind_context` (0x040a), and `sched_context/bind` (0x0501) with
/// its operands swapped: binds the scheduling context at `sc` to the
/// thread at `thread`, as its own (seL4's `SchedContext_Bind`).
pub fn bind_context(t: Tcb, thread: u64, sc: u64) {
    let r: Op = (|| {
        let thread = slot_at(t, thread)?;
        let sc = slot_at(t, sc)?;
        Ok(th::bind_context(thread, sc))
    })();
    ended(t, r);
}

/// `thread/unbind_context` (0x040b): unbinds the thread's own scheduling
/// context.
pub fn unbind_context(t: Tcb, x: &[u64; 8]) {
    ended(t, slot_at(t, x[0]).map(th::unbind_context));
}

/// `thread/suspend` (0x040c), and without `on`, `thread/resume` (0x040d)
/// (ADR 0061, rule 3).
pub fn suspend(t: Tcb, x: &[u64; 8], on: bool) {
    let r = slot_at(t, x[0]).map(|s| if on { th::suspend(s) } else { th::resume(s) });
    ended(t, r);
}

/// The page of `t`'s IPC buffer, which the register calls need: "invalid
/// argument" without one.
fn buffer_page(t: Tcb) -> Result<u64, Status> {
    match crate::ipc::object::ipc(t).buf_pa {
        0 => Err(Status::InvalidArgument),
        pa => Ok(pa),
    }
}

/// The offset in the IPC buffer of register word `i` (module docs).
const fn word_at(i: u64) -> u64 {
    msg::buffer::BUFFER_WORDS + i * msg::WORD
}

/// `thread/read_registers` (0x040e): the thread's registers, into the
/// caller's IPC buffer (module docs).
pub fn read_registers(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let thread = slot_at(t, x[0])?;
        let pa = buffer_page(t)?;
        let ctx = th::read_registers(thread).map_err(sched_status)?;
        let rest = [ctx.sp, ctx.pc, ctx.spsr, ctx.tpidr];
        for (i, &w) in ctx.x.iter().chain(&rest).enumerate() {
            crate::ipc::buffer::write_word(pa, word_at(i as u64), w);
        }
        crate::ipc::buffer::written(t);
        Ok([])
    })();
    results::<0>(t, r);
}

/// `thread/write_registers` (0x040f): the thread's registers, from the
/// caller's IPC buffer (module docs). It clears the thread's fault attempt
/// and restart mark (`crate::sched::thread::write_registers`).
pub fn write_registers(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let thread = slot_at(t, x[0])?;
        let pa = buffer_page(t)?;
        let w = |i: u64| crate::ipc::buffer::read_word(pa, word_at(i));
        let ctx = UserContext {
            x: core::array::from_fn(|i| w(i as u64)),
            sp: w(31),
            pc: w(32),
            spsr: w(33),
            tpidr: w(34),
        };
        if ctx.spsr & !crate::sched::run::SPSR_NZCV != 0 {
            return Err(Status::InvalidArgument);
        }
        th::write_registers(thread, &ctx).map_err(sched_status)
    })();
    status(t, r);
}

/// `thread/read_state` (0x0410): the thread's state in x1 to x6 (module
/// docs).
pub fn read_state(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let thread = slot_at(t, x[0])?;
        let s = th::read_state(thread).map_err(sched_status)?;
        Ok([
            u64::from(s.suspended),
            u64::from(s.job_stopped),
            u64::from(s.wait),
            u64::from(s.core),
            s.fault as u64,
            u64::from(s.stepping),
        ])
    })();
    results::<6>(t, r);
}

/// `thread/read_fp_registers` (0x0411): the thread's FP and SIMD
/// registers, into the caller's IPC buffer (module docs).
pub fn read_fp_registers(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let thread = slot_at(t, x[0])?;
        let pa = buffer_page(t)?;
        let fp = th::read_fp_registers(thread).map_err(sched_status)?;
        for (i, v) in layout::fp_words(&fp.q, fp.fpsr, fp.fpcr)
            .into_iter()
            .enumerate()
        {
            crate::ipc::buffer::write_word(pa, word_at(i as u64), v);
        }
        crate::ipc::buffer::written(t);
        Ok([])
    })();
    results::<0>(t, r);
}

/// `thread/write_fp_registers` (0x0412): the thread's FP and SIMD
/// registers, from the caller's IPC buffer (module docs).
pub fn write_fp_registers(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let thread = slot_at(t, x[0])?;
        let pa = buffer_page(t)?;
        let words: [u64; layout::FP_WORDS] =
            core::array::from_fn(|i| crate::ipc::buffer::read_word(pa, word_at(i as u64)));
        let (q, fpsr, fpcr) = layout::fp_from_words(&words);
        let fp = FpState { q, fpcr, fpsr };
        // Both are 32-bit registers in a 64-bit word.
        if (fp.fpsr | fp.fpcr) >> 32 != 0 {
            return Err(Status::InvalidArgument);
        }
        th::write_fp_registers(thread, &fp).map_err(sched_status)
    })();
    status(t, r);
}

/// `thread/read_debug` (0x0413): the thread's debug state, into the
/// caller's IPC buffer (module docs).
pub fn read_debug(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let thread = slot_at(t, x[0])?;
        let pa = buffer_page(t)?;
        let (d, counts) = hw::read(thread).map_err(hw_status)?;
        for (i, v) in layout::debug_state_words(&d, counts)
            .into_iter()
            .enumerate()
        {
            crate::ipc::buffer::write_word(pa, word_at(i as u64), v);
        }
        crate::ipc::buffer::written(t);
        Ok([])
    })();
    results::<0>(t, r);
}

/// A debug-state change's refusal as a status.
fn hw_status(e: hw::Error) -> Status {
    match e {
        hw::Error::Thread(e) => sched_status(e),
        hw::Error::Refused(aspis_kdebug::compose::Refusal::InvalidArgument) => {
            Status::InvalidArgument
        }
        hw::Error::Refused(aspis_kdebug::compose::Refusal::Misaligned) => Status::Misaligned,
    }
}

/// A word that `aspis.kernel.thread` declares 8 bits wide: one above 255
/// becomes 255, which every check refuses as past its range, after the
/// capability's (module docs).
fn narrow(w: u64) -> u8 {
    u8::try_from(w).unwrap_or(u8::MAX)
}

/// `thread/set_breakpoint` (0x0414): x1 the number, x2 the address.
pub fn set_breakpoint(t: Tcb, x: &[u64; 8]) {
    let r =
        slot_at(t, x[0]).and_then(|s| hw::set_breakpoint(s, narrow(x[1]), x[2]).map_err(hw_status));
    status(t, r);
}

/// `thread/set_watchpoint` (0x0415): x1 the number, x2 the address, x3 the
/// size, x4 the access.
pub fn set_watchpoint(t: Tcb, x: &[u64; 8]) {
    let r = slot_at(t, x[0]).and_then(|s| {
        hw::set_watchpoint(s, narrow(x[1]), x[2], narrow(x[3]), narrow(x[4])).map_err(hw_status)
    });
    status(t, r);
}

/// `thread/unset_breakpoint` (0x0416): x1 the kind, x2 the number.
pub fn unset_breakpoint(t: Tcb, x: &[u64; 8]) {
    let r =
        slot_at(t, x[0]).and_then(|s| hw::unset(s, narrow(x[1]), narrow(x[2])).map_err(hw_status));
    status(t, r);
}

/// `thread/configure_single_stepping` (0x0417): x1 the instructions
/// between faults, 0 for none.
pub fn configure_single_stepping(t: Tcb, x: &[u64; 8]) {
    let r =
        slot_at(t, x[0]).and_then(|s| hw::configure_single_stepping(s, x[1]).map_err(hw_status));
    status(t, r);
}
