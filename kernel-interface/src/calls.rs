// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The functions that are one system call each (`kabi::Impl::Call`).
//!
//! Each is `kil_<interface>_v1_<method>`, made by one [`stub!`] row that
//! names its call number, its registers and its status translation. A
//! function:
//!
//! 1. reads its request, and loads the call's registers from it (x0 the
//!    target, unless the method is `[static]`), and, for a method that
//!    sends a message, x2 to x5 from the IPC buffer's octets 0 to 31, each
//!    register the big-endian reading of its 8 octets (K28's mirror);
//! 2. makes the call, `svc #N`, where N is the call's number in `kabi`.
//!    The `svc` is the call's only instruction, so a long call the kernel
//!    restarts (`pc -= 4`) is made again with its registers unchanged;
//! 3. writes its results, whatever the status, so detail such as
//!    `its_setup`'s `need_bits` reaches the caller, and, for a method that
//!    receives a message, x2 to x5 back into the buffer's octets 0 to 31;
//! 4. returns the status translated into a return word (K30;
//!    `kinterface::status`).
//!
//! Each function holds its own `svc`, inlined from [`svc!`], and is never
//! inlined into another (`#[inline(never)]`), so the build's scan finds
//! each `svc` inside the function the entry table names for its number.
//! The compiler may duplicate the `asm!` block onto two paths, as it does
//! where a buffer may be null; each copy is the same lone `svc`.
//!
//! A row's registers follow the call tables (kernel specification, "The
//! private ABI"; the test trap's tables in `kernel/src/testing/trap.rs`): by default x0 is the
//! target, the request's fields go to x1 onward in order, a deadline to
//! x7, and the results come from x1 onward in order.

use crate::abi::*;
use crate::{load, store};
use kinterface::status::{Kind, kind_of, translate};

/// The registers a call takes and returns: x0 to x7 (K28).
#[derive(Clone, Copy, Default)]
pub struct Regs {
    pub x0: u64,
    pub x1: u64,
    pub x2: u64,
    pub x3: u64,
    pub x4: u64,
    pub x5: u64,
    pub x6: u64,
    pub x7: u64,
}

/// Makes the system call numbered `$n` with the registers in `$x`, and
/// puts what the kernel returns back in `$x`.
///
/// The kernel returns x0 to x7, and leaves every other register as it
/// was; x8 to x17 are marked clobbered anyway, at little cost, so the
/// stubs assume nothing about them. The call may read and write memory:
/// the IPC buffer, a listing's slots, a mapping. It needs no stack.
macro_rules! svc {
    ($n:expr, $x:ident) => {
        // SAFETY: a system call into the kernel, which checks every
        // argument (ADR 0059; K58). It changes only x0 to x7, which are
        // the asm's operands, the clobbered registers, and memory the
        // caller passed by address, which the asm may touch (no `nomem`).
        unsafe {
            core::arch::asm!(
                "svc #{n}",
                n = const $n,
                inout("x0") $x.x0,
                inout("x1") $x.x1,
                inout("x2") $x.x2,
                inout("x3") $x.x3,
                inout("x4") $x.x4,
                inout("x5") $x.x5,
                inout("x6") $x.x6,
                inout("x7") $x.x7,
                out("x8") _,
                out("x9") _,
                out("x10") _,
                out("x11") _,
                out("x12") _,
                out("x13") _,
                out("x14") _,
                out("x15") _,
                out("x16") _,
                out("x17") _,
                options(nostack),
            )
        }
    };
}
pub(crate) use svc;

/// The IPC buffer's message area that x2 to x5 mirror: its first four
/// words, octets 0 to 31 (K28).
type Mirror = [u64; 4];

/// Loads x2 to x5 from the IPC buffer's octets 0 to 31, each the
/// big-endian reading of its 8 octets (K28). A null or misaligned buffer
/// leaves them 0.
///
/// # Safety
///
/// A non-null, aligned `buffer` must be valid for reading 32 octets.
unsafe fn mirror_in(x: &mut Regs, buffer: *const u8) {
    let m = buffer.cast::<Mirror>();
    if m.is_null() || !m.is_aligned() {
        return;
    }
    // SAFETY: the caller's promise: 32 readable octets, and `m` is
    // aligned.
    let [w0, w1, w2, w3] = unsafe { m.read() };
    // Each word as its octets read big-endian.
    (x.x2, x.x3, x.x4, x.x5) = (be(w0), be(w1), be(w2), be(w3));
}

/// Stores x2 to x5 into the IPC buffer's octets 0 to 31, big-endian
/// (K28). A null or misaligned buffer is left alone.
///
/// # Safety
///
/// A non-null, aligned `buffer` must be valid for writing 32 octets.
unsafe fn mirror_out(x: &Regs, buffer: *mut u8) {
    let m = buffer.cast::<Mirror>();
    if m.is_null() || !m.is_aligned() {
        return;
    }
    // SAFETY: the caller's promise: 32 writable octets, and `m` is
    // aligned.
    unsafe { m.write([be(x.x2), be(x.x3), be(x.x4), be(x.x5)]) };
}

/// Converts between a word as memory holds it and the big-endian reading
/// of its octets (one `rev` on AArch64, which is little-endian).
fn be(w: u64) -> u64 {
    u64::from_be_bytes(w.to_ne_bytes())
}

/// One function that is one system call.
///
/// `stub!(symbol, CALL, iface::method, Kind, mirror(in, out), { x1 =
/// field, .. }, { field = x1, .. })`: the call number is `kabi::call::CALL`;
/// the request's fields load the registers named; the registers named
/// store the results' fields. x0 holds the target unless a field names
/// it. The ABI module is `abi::<iface>`, the method's module in it
/// `method`.
macro_rules! stub {
    (
        $name:ident, $call:ident, $iface:ident :: $method:ident, $kind:ident,
        mirror($mi:literal, $mo:literal),
        { $($ri:ident = $fi:ident),* $(,)? },
        { $($fo:ident = $ro:ident),* $(,)? } $(,)?
    ) => {
        #[doc = concat!(
            "`", stringify!($iface), "/", stringify!($method),
            "`: `svc #", stringify!($call), "`."
        )]
        ///
        /// # Safety
        ///
        /// `req` and `out` are null or valid and aligned for their
        /// layouts; a non-null `ipc_buffer` is the caller's IPC buffer.
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub unsafe extern "C" fn $name(
            target: u64,
            req: *const $iface::$method::In,
            out: *mut $iface::$method::Out,
            ipc_buffer: *mut u8,
        ) -> u64 {
            let _ = ipc_buffer;
            // SAFETY: the caller's promise for `req`.
            let r = unsafe { load(req) };
            let _ = r;
            let mut x = Regs {
                x0: target,
                ..Regs::default()
            };
            $( x.$ri = r.$fi; )*
            if $mi {
                // SAFETY: the caller's promise for the buffer.
                unsafe { mirror_in(&mut x, ipc_buffer) };
            }
            svc!(kabi::call::$call, x);
            if $mo {
                // SAFETY: the caller's promise for the buffer.
                unsafe { mirror_out(&x, ipc_buffer) };
            }
            #[allow(unused_mut)]
            let mut o = <$iface::$method::Out>::default();
            $( o.$fo = x.$ro; )*
            // SAFETY: the caller's promise for `out`.
            unsafe { store(out, o) };
            // The kind written here is the one a test kernel's status
            // check uses (`kinterface::status::kind_of`; K30).
            const {
                assert!(matches!(
                    (Kind::$kind, kind_of(kabi::call::$call)),
                    (Kind::Plain, Kind::Plain) | (Kind::Session, Kind::Session)
                ))
            };
            translate(x.x0, $iface::$method::ERRORS, Kind::$kind)
        }
    };
}

// aspis.kernel.endpoint. A send's status 3 and 4 are the session's end
// (`Kind::Session`); the message is mirrored both ways.
stub! {
    kil_endpoint_v1_send, ENDPOINT_SEND, endpoint_v1::send, Session, mirror(true, false),
    { x1 = msg_info, x7 = deadline },
    {},
}
stub! {
    kil_endpoint_v1_nb_send, ENDPOINT_NB_SEND, endpoint_v1::nb_send, Session, mirror(true, false),
    { x1 = msg_info },
    {},
}
stub! {
    kil_endpoint_v1_call, ENDPOINT_CALL, endpoint_v1::call, Session, mirror(true, true),
    { x1 = msg_info, x7 = deadline },
    { result_info = x1, result_badge = x6 },
}
stub! {
    kil_endpoint_v1_recv, ENDPOINT_RECV, endpoint_v1::recv, Plain, mirror(false, true),
    { x6 = reply, x7 = deadline },
    { result_info = x1, result_badge = x6 },
}
stub! {
    kil_endpoint_v1_reply_recv, ENDPOINT_REPLY_RECV,
    endpoint_v1::reply_recv, Plain, mirror(true, true),
    { x1 = msg_info, x6 = reply, x7 = deadline },
    { result_info = x1, result_badge = x6 },
}
stub! {
    kil_endpoint_v1_cancel_badged_sends, ENDPOINT_CANCEL_BADGED_SENDS,
    endpoint_v1::cancel_badged_sends, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_endpoint_v1_set_calls_only, ENDPOINT_SET_CALLS_ONLY,
    endpoint_v1::set_calls_only, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_endpoint_v1_calls_only, ENDPOINT_CALLS_ONLY,
    endpoint_v1::calls_only, Plain, mirror(false, false),
    {},
    { marked = x1 },
}

// aspis.kernel.reply: x0 the reply object, x1 the info word.
stub! {
    kil_reply_v1_reply, REPLY_REPLY, reply_v1::reply, Plain, mirror(true, false),
    { x1 = msg_info },
    {},
}

// aspis.kernel.wait_set
stub! {
    kil_wait_set_v1_add, WAIT_SET_ADD, wait_set_v1::add, Plain, mirror(false, false),
    { x1 = entry, x2 = eventcount, x3 = target },
    {},
}
stub! {
    kil_wait_set_v1_remove, WAIT_SET_REMOVE, wait_set_v1::remove, Plain, mirror(false, false),
    { x1 = entry },
    {},
}
stub! {
    kil_wait_set_v1_wait, WAIT_SET_WAIT, wait_set_v1::wait, Plain, mirror(false, false),
    { x7 = deadline },
    { result = x1 },
}

// aspis.kernel.eventcount
stub! {
    kil_eventcount_v1_advance, EVENTCOUNT_ADVANCE,
    eventcount_v1::advance, Plain, mirror(false, false),
    {},
    { result = x1 },
}
stub! {
    kil_eventcount_v1_wait, EVENTCOUNT_WAIT, eventcount_v1::wait, Plain, mirror(false, false),
    { x1 = target, x7 = deadline },
    { result = x1 },
}
stub! {
    kil_eventcount_v1_read, EVENTCOUNT_READ, eventcount_v1::read, Plain, mirror(false, false),
    {},
    { result = x1 },
}

// aspis.kernel.thread
stub! {
    kil_thread_v1_cancel, THREAD_CANCEL, thread_v1::cancel, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_thread_v1_bind_eventcount, THREAD_BIND_EVENTCOUNT,
    thread_v1::bind_eventcount, Plain, mirror(false, false),
    { x1 = eventcount },
    {},
}
stub! {
    kil_thread_v1_unbind_eventcount, THREAD_UNBIND_EVENTCOUNT,
    thread_v1::unbind_eventcount, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_thread_v1_set_ipc_buffer, THREAD_SET_IPC_BUFFER,
    thread_v1::set_ipc_buffer, Plain, mirror(false, false),
    { x1 = memory, x2 = address },
    {},
}
stub! {
    kil_thread_v1_yield, THREAD_YIELD, thread_v1::r#yield, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_thread_v1_configure_space, THREAD_CONFIGURE_SPACE,
    thread_v1::configure_space, Plain, mirror(false, false),
    { x1 = cnode, x2 = space },
    {},
}
stub! {
    kil_thread_v1_set_endpoint, THREAD_SET_ENDPOINT,
    thread_v1::set_endpoint, Plain, mirror(false, false),
    { x1 = role, x2 = endpoint },
    {},
}
stub! {
    kil_thread_v1_set_priority, THREAD_SET_PRIORITY,
    thread_v1::set_priority, Plain, mirror(false, false),
    { x1 = authority, x2 = priority },
    {},
}
stub! {
    kil_thread_v1_set_mcp, THREAD_SET_MCP, thread_v1::set_mcp, Plain, mirror(false, false),
    { x1 = authority, x2 = mcp },
    {},
}
stub! {
    kil_thread_v1_bind_context, THREAD_BIND_CONTEXT,
    thread_v1::bind_context, Plain, mirror(false, false),
    { x1 = context },
    {},
}
stub! {
    kil_thread_v1_unbind_context, THREAD_UNBIND_CONTEXT,
    thread_v1::unbind_context, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_thread_v1_suspend, THREAD_SUSPEND, thread_v1::suspend, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_thread_v1_resume, THREAD_RESUME, thread_v1::resume, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_thread_v1_read_registers, THREAD_READ_REGISTERS,
    thread_v1::read_registers, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_thread_v1_write_registers, THREAD_WRITE_REGISTERS,
    thread_v1::write_registers, Plain, mirror(false, false),
    {},
    {},
}
// Minor 1.1: the debugger's calls (C70). The FP registers and the debug
// state travel in the IPC buffer, as the registers do.
stub! {
    kil_thread_v1_read_state, THREAD_READ_STATE,
    thread_v1::read_state, Plain, mirror(false, false),
    {},
    {
        result_suspended = x1, result_job_stopped = x2, result_wait = x3,
        result_core = x4, result_fault = x5, result_stepping = x6,
    },
}
stub! {
    kil_thread_v1_read_fp_registers, THREAD_READ_FP_REGISTERS,
    thread_v1::read_fp_registers, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_thread_v1_write_fp_registers, THREAD_WRITE_FP_REGISTERS,
    thread_v1::write_fp_registers, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_thread_v1_read_debug, THREAD_READ_DEBUG,
    thread_v1::read_debug, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_thread_v1_set_breakpoint, THREAD_SET_BREAKPOINT,
    thread_v1::set_breakpoint, Plain, mirror(false, false),
    { x1 = number, x2 = address },
    {},
}
stub! {
    kil_thread_v1_set_watchpoint, THREAD_SET_WATCHPOINT,
    thread_v1::set_watchpoint, Plain, mirror(false, false),
    { x1 = number, x2 = address, x3 = size, x4 = access },
    {},
}
stub! {
    kil_thread_v1_unset_breakpoint, THREAD_UNSET_BREAKPOINT,
    thread_v1::unset_breakpoint, Plain, mirror(false, false),
    { x1 = kind, x2 = number },
    {},
}
stub! {
    kil_thread_v1_configure_single_stepping, THREAD_CONFIGURE_SINGLE_STEPPING,
    thread_v1::configure_single_stepping, Plain, mirror(false, false),
    { x1 = instructions },
    {},
}

// aspis.kernel.sched_context
stub! {
    kil_sched_context_v1_bind, SCHED_CONTEXT_BIND,
    sched_context_v1::bind, Plain, mirror(false, false),
    { x1 = thread },
    {},
}
stub! {
    kil_sched_context_v1_unbind, SCHED_CONTEXT_UNBIND,
    sched_context_v1::unbind, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_sched_context_v1_unbind_object, SCHED_CONTEXT_UNBIND_OBJECT,
    sched_context_v1::unbind_object, Plain, mirror(false, false),
    { x1 = thread },
    {},
}
stub! {
    kil_sched_context_v1_consumed, SCHED_CONTEXT_CONSUMED,
    sched_context_v1::consumed, Plain, mirror(false, false),
    {},
    { result = x1 },
}

// aspis.kernel.sched_control
stub! {
    kil_sched_control_v1_configure, SCHED_CONTROL_CONFIGURE,
    sched_control_v1::configure, Plain, mirror(false, false),
    { x1 = context, x2 = budget, x3 = period, x4 = extra_refills, x5 = badge, x6 = flags },
    {},
}

// aspis.kernel.cnode, as seL4's CNode invocations: x0 the CNode, x1 and
// x2 the slot's index and depth. identify and copy_table are in
// `library`, which maps kinds.
stub! {
    kil_cnode_v1_revoke, CNODE_REVOKE, cnode_v1::revoke, Plain, mirror(false, false),
    { x1 = index, x2 = depth },
    { result = x1 },
}
stub! {
    kil_cnode_v1_delete, CNODE_DELETE, cnode_v1::delete, Plain, mirror(false, false),
    { x1 = index, x2 = depth },
    {},
}
stub! {
    kil_cnode_v1_copy, CNODE_COPY, cnode_v1::copy, Plain, mirror(false, false),
    { x1 = index, x2 = depth, x3 = source_cnode, x4 = source_index, x5 = source_depth,
      x6 = rights },
    {},
}
stub! {
    kil_cnode_v1_mint, CNODE_MINT, cnode_v1::mint, Plain, mirror(false, false),
    { x1 = index, x2 = depth, x3 = source_cnode, x4 = source_index, x5 = source_depth,
      x6 = rights, x7 = data },
    {},
}
stub! {
    kil_cnode_v1_mutate, CNODE_MUTATE, cnode_v1::mutate, Plain, mirror(false, false),
    { x1 = index, x2 = depth, x3 = source_cnode, x4 = source_index, x5 = source_depth, x6 = data },
    {},
}
stub! {
    kil_cnode_v1_move, CNODE_MOVE, cnode_v1::r#move, Plain, mirror(false, false),
    { x1 = index, x2 = depth, x3 = source_cnode, x4 = source_index, x5 = source_depth },
    {},
}

// aspis.kernel.untyped. retype is in `library`, which maps the kind.
stub! {
    kil_untyped_v1_make_memory, UNTYPED_MAKE_MEMORY,
    untyped_v1::make_memory, Plain, mirror(false, false),
    { x1 = pages, x2 = destination },
    {},
}
stub! {
    kil_untyped_v1_make_pager, UNTYPED_MAKE_PAGER,
    untyped_v1::make_pager, Plain, mirror(false, false),
    { x1 = endpoint, x2 = pages, x3 = fetch_timeout, x4 = flags, x5 = destination },
    {},
}
stub! {
    kil_untyped_v1_make_device_memory, UNTYPED_MAKE_DEVICE_MEMORY,
    untyped_v1::make_device_memory, Plain, mirror(false, false),
    { x1 = size_bits, x2 = destination },
    {},
}

// aspis.kernel.address_space. word_wait and word_wake are `[static]`.
stub! {
    kil_address_space_v1_unmap, ADDRESS_SPACE_UNMAP,
    address_space_v1::unmap, Plain, mirror(false, false),
    { x1 = address, x2 = pages },
    {},
}
stub! {
    kil_address_space_v1_list, ADDRESS_SPACE_LIST,
    address_space_v1::list, Plain, mirror(false, false),
    { x1 = cursor, x2 = destination },
    { mappings_count = x1, next = x2, yielded = x3 },
}
stub! {
    kil_address_space_v1_word_wait, ADDRESS_SPACE_WORD_WAIT,
    address_space_v1::word_wait, Plain, mirror(false, false),
    { x0 = address, x1 = size, x2 = expected, x7 = deadline },
    {},
}
stub! {
    kil_address_space_v1_word_wake, ADDRESS_SPACE_WORD_WAKE,
    address_space_v1::word_wake, Plain, mirror(false, false),
    { x0 = address, x1 = count },
    { result = x1 },
}
// Minor 1.1: a debugger's reads and writes (C70). The octets travel in
// the IPC buffer; a read's count comes back in x1.
stub! {
    kil_address_space_v1_read_memory, ADDRESS_SPACE_READ_MEMORY,
    address_space_v1::read_memory, Plain, mirror(false, false),
    { x1 = address, x2 = length },
    { data_length = x1 },
}
stub! {
    kil_address_space_v1_write_memory, ADDRESS_SPACE_WRITE_MEMORY,
    address_space_v1::write_memory, Plain, mirror(false, false),
    { x1 = address, x2 = memory },
    {},
}

// aspis.kernel.memory, and device_memory's map, the same call.
stub! {
    kil_memory_v1_map, MEMORY_MAP, memory_v1::map, Plain, mirror(false, false),
    { x1 = space, x2 = address, x3 = offset, x4 = pages, x5 = rights, x6 = fetch_timeout },
    {},
}
stub! {
    kil_device_memory_v1_map, MEMORY_MAP, device_memory_v1::map, Plain, mirror(false, false),
    { x1 = space, x2 = address, x3 = offset, x4 = pages, x5 = rights, x6 = fetch_timeout },
    {},
}
stub! {
    kil_memory_v1_clone, MEMORY_CLONE, memory_v1::clone, Plain, mirror(false, false),
    { x1 = memory, x2 = offset, x3 = pages, x4 = destination },
    {},
}
stub! {
    kil_memory_v1_decommit, MEMORY_DECOMMIT, memory_v1::decommit, Plain, mirror(false, false),
    { x1 = offset, x2 = pages },
    {},
}
stub! {
    kil_memory_v1_info, MEMORY_INFO, memory_v1::info, Plain, mirror(false, false),
    {},
    { pages = x1, flags = x2, resident = x3 },
}

// aspis.kernel.pager_object. info is memory's call.
stub! {
    kil_pager_object_v1_derive, PAGER_OBJECT_DERIVE,
    pager_object_v1::derive, Plain, mirror(false, false),
    { x1 = destination, x2 = rights },
    {},
}
stub! {
    kil_pager_object_v1_supply, PAGER_OBJECT_SUPPLY,
    pager_object_v1::supply, Plain, mirror(false, false),
    { x1 = offset, x2 = pages, x3 = source },
    { supplied = x1, not_pending = x2 },
}
stub! {
    kil_pager_object_v1_fail, PAGER_OBJECT_FAIL,
    pager_object_v1::fail, Plain, mirror(false, false),
    { x1 = offset, x2 = pages, x3 = key_w0, x4 = key_w1, x5 = key_w2, x6 = key_w3, x7 = key_w4 },
    { failed = x1, not_pending = x2 },
}
stub! {
    kil_pager_object_v1_read_ahead, PAGER_OBJECT_READ_AHEAD,
    pager_object_v1::read_ahead, Plain, mirror(false, false),
    { x1 = offset, x2 = pages },
    { marked = x1, skipped = x2 },
}
stub! {
    kil_pager_object_v1_query, PAGER_OBJECT_QUERY,
    pager_object_v1::query, Plain, mirror(false, false),
    { x1 = offset, x2 = pages, x3 = flags },
    { dirty = x1, accessed = x2, resident = x3 },
}
stub! {
    kil_pager_object_v1_clean, PAGER_OBJECT_CLEAN,
    pager_object_v1::clean, Plain, mirror(false, false),
    { x1 = offset, x2 = pages },
    {},
}
stub! {
    kil_pager_object_v1_evict, PAGER_OBJECT_EVICT,
    pager_object_v1::evict, Plain, mirror(false, false),
    { x1 = offset, x2 = pages },
    {},
}
stub! {
    kil_pager_object_v1_info, MEMORY_INFO, pager_object_v1::info, Plain, mirror(false, false),
    {},
    { pages = x1, flags = x2, resident = x3 },
}

// aspis.kernel.job. lend_memory is lend's call, as are job_memory's.
stub! {
    kil_job_v1_make_child, JOB_MAKE_CHILD, job_v1::make_child, Plain, mirror(false, false),
    { x1 = memory, x2 = destination, x3 = limit },
    {},
}
stub! {
    kil_job_v1_carve, JOB_CARVE, job_v1::carve, Plain, mirror(false, false),
    { x1 = child, x2 = unit, x3 = amount, x4 = destination },
    { result = x1 },
}
stub! {
    kil_job_v1_lend, JOB_LEND, job_v1::lend, Plain, mirror(false, false),
    { x1 = target, x2 = unit, x3 = amount, x4 = destination },
    { result = x1 },
}
stub! {
    kil_job_v1_take_back, JOB_TAKE_BACK, job_v1::take_back, Plain, mirror(false, false),
    { x1 = unit, x2 = amount },
    { result = x1 },
}
stub! {
    kil_job_v1_list_pieces, JOB_LIST_PIECES, job_v1::list_pieces, Plain, mirror(false, false),
    { x1 = cursor },
    { pieces_count = x1, next = x2 },
}
stub! {
    kil_job_v1_give_device, JOB_GIVE_DEVICE, job_v1::give_device, Plain, mirror(false, false),
    { x1 = device, x2 = destination },
    {},
}
stub! {
    kil_job_v1_set_limit, JOB_SET_LIMIT, job_v1::set_limit, Plain, mirror(false, false),
    { x1 = child, x2 = limit },
    {},
}
stub! {
    kil_job_v1_set_share, JOB_SET_SHARE, job_v1::set_share, Plain, mirror(false, false),
    { x1 = child, x2 = core, x3 = budget, x4 = period },
    {},
}
stub! {
    kil_job_v1_set_memory_endpoint, JOB_SET_MEMORY_ENDPOINT,
    job_v1::set_memory_endpoint, Plain, mirror(false, false),
    { x1 = endpoint },
    {},
}
stub! {
    kil_job_v1_stop, JOB_STOP, job_v1::stop, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_job_v1_resume, JOB_RESUME, job_v1::resume, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_job_v1_end, JOB_END, job_v1::end, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_job_v1_list_threads, JOB_LIST_THREADS, job_v1::list_threads, Plain, mirror(false, false),
    { x1 = cursor, x2 = threads, x3 = spaces },
    { entries_count = x1, next = x2, yielded = x3 },
}
stub! {
    kil_job_v1_list_children, JOB_LIST_CHILDREN,
    job_v1::list_children, Plain, mirror(false, false),
    { x1 = cursor, x2 = children },
    { entries_count = x1, next = x2, yielded = x3 },
}
stub! {
    kil_job_v1_info, JOB_INFO, job_v1::info, Plain, mirror(false, false),
    {},
    { free = x1, reserved = x2, borrowed = x3 },
}
stub! {
    kil_job_v1_derive_memory, JOB_DERIVE_MEMORY,
    job_v1::derive_memory, Plain, mirror(false, false),
    { x1 = destination },
    {},
}
stub! {
    kil_job_v1_answer, JOB_ANSWER, job_v1::answer, Plain, mirror(false, false),
    { x1 = sequence, x2 = answer },
    {},
}
stub! {
    kil_job_v1_owns, JOB_OWNS, job_v1::owns, Plain, mirror(false, false),
    { x1 = memory },
    { result = x1 },
}
stub! {
    kil_job_v1_give_root, JOB_GIVE_ROOT, job_v1::give_root, Plain, mirror(false, false),
    { x1 = piece },
    {},
}
stub! {
    kil_job_v1_lend_memory, JOB_LEND, job_v1::lend_memory, Plain, mirror(false, false),
    { x1 = target, x2 = unit, x3 = amount, x4 = destination },
    { result = x1 },
}

// aspis.kernel.job_memory: job's calls, on a job memory capability.
stub! {
    kil_job_memory_v1_lend, JOB_LEND, job_memory_v1::lend, Plain, mirror(false, false),
    { x1 = target, x2 = unit, x3 = amount, x4 = destination },
    { result = x1 },
}
stub! {
    kil_job_memory_v1_lend_memory, JOB_LEND,
    job_memory_v1::lend_memory, Plain, mirror(false, false),
    { x1 = target, x2 = unit, x3 = amount, x4 = destination },
    { result = x1 },
}
stub! {
    kil_job_memory_v1_take_back, JOB_TAKE_BACK,
    job_memory_v1::take_back, Plain, mirror(false, false),
    { x1 = unit, x2 = amount },
    { result = x1 },
}
stub! {
    kil_job_memory_v1_list_pieces, JOB_LIST_PIECES,
    job_memory_v1::list_pieces, Plain, mirror(false, false),
    { x1 = cursor },
    { pieces_count = x1, next = x2 },
}
stub! {
    kil_job_memory_v1_info, JOB_INFO, job_memory_v1::info, Plain, mirror(false, false),
    {},
    { free = x1, reserved = x2, borrowed = x3 },
}
stub! {
    kil_job_memory_v1_answer, JOB_ANSWER, job_memory_v1::answer, Plain, mirror(false, false),
    { x1 = sequence, x2 = answer },
    {},
}
stub! {
    kil_job_memory_v1_give_root, JOB_GIVE_ROOT,
    job_memory_v1::give_root, Plain, mirror(false, false),
    { x1 = piece },
    {},
}

// aspis.kernel.interrupt_control. Only its_setup returns `need_bits`, in
// x1, on `invalid_argument` (K38); the others leave it 0, absent.
stub! {
    kil_interrupt_control_v1_get, INTERRUPT_CONTROL_GET,
    interrupt_control_v1::get, Plain, mirror(false, false),
    { x1 = intid, x2 = mode, x3 = destination },
    {},
}
stub! {
    kil_interrupt_control_v1_msi_alloc, INTERRUPT_CONTROL_MSI_ALLOC,
    interrupt_control_v1::msi_alloc, Plain, mirror(false, false),
    { x1 = requester, x2 = count, x3 = table, x4 = destination },
    { doorbell = x1, data = x2, handlers = x3 },
}
stub! {
    kil_interrupt_control_v1_its_setup, INTERRUPT_CONTROL_ITS_SETUP,
    interrupt_control_v1::its_setup, Plain, mirror(false, false),
    { x1 = memory },
    { invalid_argument_need_bits = x1 },
}

// aspis.kernel.device (C20a). Only setup returns `need_bits`, in x1, on
// `invalid_argument` (K85); the others leave it 0, absent.
stub! {
    kil_device_v1_setup, DEVICE_SETUP, device_v1::setup, Plain, mirror(false, false),
    { x1 = memory },
    { invalid_argument_need_bits = x1 },
}
stub! {
    kil_device_v1_make_device, DEVICE_MAKE_DEVICE,
    device_v1::make_device, Plain, mirror(false, false),
    { x1 = requester, x2 = memory, x3 = bits, x4 = destination },
    {},
}
stub! {
    kil_device_v1_narrow, DEVICE_NARROW, device_v1::narrow, Plain, mirror(false, false),
    { x1 = first, x2 = last, x3 = destination },
    {},
}
stub! {
    kil_device_v1_info, DEVICE_INFO, device_v1::info, Plain, mirror(false, false),
    {},
    { control = x1, first = x2, last = x3, translated = x4 },
}
stub! {
    kil_device_v1_map, DEVICE_MAP, device_v1::map, Plain, mirror(false, false),
    { x1 = memory, x2 = io_address, x3 = offset, x4 = pages, x5 = access },
    { device_address = x1, contiguous = x2 },
}
stub! {
    kil_device_v1_unmap, DEVICE_UNMAP, device_v1::unmap, Plain, mirror(false, false),
    { x1 = io_address },
    {},
}
stub! {
    kil_device_v1_resolve, DEVICE_RESOLVE, device_v1::resolve, Plain, mirror(false, false),
    { x1 = io_address },
    { device_address = x1, contiguous = x2 },
}
stub! {
    kil_device_v1_faults, DEVICE_FAULTS, device_v1::faults, Plain, mirror(false, false),
    {},
    { count = x1, address = x2, reason = x3, write = x4 },
}
stub! {
    kil_device_v1_msi_alloc, DEVICE_MSI_ALLOC,
    device_v1::msi_alloc, Plain, mirror(false, false),
    { x1 = count, x2 = table, x3 = destination },
    { doorbell = x1, data = x2, handlers = x3 },
}

// aspis.kernel.power (C72). Neither returns, unless it is refused.
stub! {
    kil_power_v1_system_off, POWER_SYSTEM_OFF, power_v1::system_off, Plain, mirror(false, false),
    { x1 = reason },
    {},
}
stub! {
    kil_power_v1_system_reset, POWER_SYSTEM_RESET,
    power_v1::system_reset, Plain, mirror(false, false),
    { x1 = reason },
    {},
}

// aspis.kernel.interrupt_handler
stub! {
    kil_interrupt_handler_v1_ack, INTERRUPT_HANDLER_ACK,
    interrupt_handler_v1::ack, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_interrupt_handler_v1_set_eventcount, INTERRUPT_HANDLER_SET_EVENTCOUNT,
    interrupt_handler_v1::set_eventcount, Plain, mirror(false, false),
    { x1 = eventcount },
    {},
}
stub! {
    kil_interrupt_handler_v1_clear, INTERRUPT_HANDLER_CLEAR,
    interrupt_handler_v1::clear, Plain, mirror(false, false),
    {},
    {},
}

// aspis.kernel.log_ring. read: x1 the position to read after, x2 the
// text offset, x3 1 if x1 is given. write's text is in the IPC buffer.
stub! {
    kil_log_ring_v1_read, LOG_RING_READ, log_ring_v1::read, Plain, mirror(false, false),
    { x1 = after, x2 = offset, x3 = after_present },
    { position = x1, written = x2, length = x3, present = x4, lost = x5 },
}
stub! {
    kil_log_ring_v1_wait, LOG_RING_WAIT, log_ring_v1::wait, Plain, mirror(false, false),
    { x1 = count, x7 = deadline },
    { result = x1 },
}
stub! {
    kil_log_ring_v1_write, LOG_RING_WRITE, log_ring_v1::write, Plain, mirror(false, false),
    { x1 = level },
    {},
}

// aspis.kernel.boot_framebuffer (C24). claim's result is in the IPC
// buffer.
stub! {
    kil_boot_framebuffer_v1_claim, BOOT_FRAMEBUFFER_CLAIM,
    boot_framebuffer_v1::claim, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_boot_framebuffer_v1_retire, BOOT_FRAMEBUFFER_RETIRE,
    boot_framebuffer_v1::retire, Plain, mirror(false, false),
    {},
    {},
}
stub! {
    kil_boot_framebuffer_v1_state, BOOT_FRAMEBUFFER_STATE,
    boot_framebuffer_v1::state, Plain, mirror(false, false),
    {},
    { result = x1 },
}
stub! {
    kil_boot_framebuffer_v1_info, BOOT_FRAMEBUFFER_INFO,
    boot_framebuffer_v1::info, Plain, mirror(false, false),
    {},
    { width = x1, height = x2, stride = x3, format = x4, offset = x5, octets = x6 },
}
