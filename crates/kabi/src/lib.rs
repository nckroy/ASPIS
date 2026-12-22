// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The private application binary interface (ABI) between the kernel and
//! the kernel interface library (C17a; ADR 0059, rule 2; kernel
//! specification K28, K30, K58, "The kernel interface library").
//!
//! Only the kernel and the library know what is here. Programs call the
//! library's functions through its entry table, and never see a call
//! number or a kind code, so the kernel may renumber them in any release
//! that ships a matching library (ADR 0059, rules 2 and 4). `aspis-rt`
//! never depends on this crate.
//!
//! **Call numbers** ([`call`]). A system call is `svc #imm`, and its 16-bit
//! immediate is the call's number, which the kernel reads from the
//! exception syndrome (ESR_EL1's ISS bits 0 to 15). A number is
//! `(block << 8) | op`: the block is the low byte of the ADR 0070 number of
//! the interface that owns the call, and op is the method's number there,
//! never 0. So `svc #0x0303` is `aspis.kernel.eventcount` (0x0103) method
//! 3, read. One system call per operation, numbered in the immediate, is
//! a departure from seL4, which takes `svc #0` with the number in x7
//! (ADR 0047, rule 3). The registers are K28's, unchanged.
//!
//! | Numbers | Meaning |
//! |---|---|
//! | [`REAL_FIRST`]–[`REAL_LAST`] | Real numbers, blocks 0x00 to 0x16; block 0x14 is `aspis.kernel.clock`'s (0x0114), which makes no call |
//! | [`SPARE_FIRST`]–[`SPARE_LAST`] | Spare: blocks 0x17 to 0x1f match ADR 0070's spare interface numbers 0x0117 to 0x011f; today an unknown-system-call fault |
//! | [`FAULT_FROM`] and up | Always an unknown-system-call fault |
//! | [`TEST_UART_READ`] | The root server's UART read, in test builds only; spare, so a fault, in production |
//! | [`TRAP`] | The test trap, in test builds only |
//!
//! A number the kernel doesn't know, or any `svc` from outside the
//! library's code range, raises the unknown-system-call fault, which
//! carries the immediate (`aspis.kernel.fault`'s `unknown_syscall`). The
//! range check comes before dispatch.
//!
//! **The method table** ([`METHODS`]). Each row is one method of one
//! `[kernel]` interface major, and says how the library makes it: one
//! system call ([`Impl::Call`]), code of its own that may make several
//! ([`Impl::Library`]), or nothing yet, for an interface whose kernel
//! object a later chunk builds ([`Impl::Unbuilt`]). A method declared on
//! two interfaces, because its target may be of either kind, names one
//! call from both: `pager_object/info` is `memory/info`'s call. Each call
//! has exactly one home row, on the interface whose block it is in, whose
//! method number is its op. `cargo xtask idl` checks the table against the
//! interface files, and the library's build checks that every `svc` in its
//! code is a number here, inside the function the entry table names for it
//! (K58).
//!
//! **Kind codes** ([`kind`]). `cnode/identify` returns one, and
//! `untyped/retype` takes one. They are the kernel's capability tags
//! (`kcap::cap::Kind::code`); the library maps them to the public kinds,
//! which are ADR 0070's interface numbers (kernel specification K75).

#![no_std]
#![forbid(unsafe_code)]

/// The first real call number.
pub const REAL_FIRST: u16 = 0x0001;
/// The last real call number: block 0x16, `aspis.kernel.power`'s. Block
/// 0x14 before it holds none: its interface, `aspis.kernel.clock` (0x0114),
/// makes no call, since the library runs it at EL0.
pub const REAL_LAST: u16 = 0x16ff;
/// The first spare number, block 0x17. Blocks 0x17 to 0x1f match ADR 0070's
/// spare interface numbers 0x0117 to 0x011f.
pub const SPARE_FIRST: u16 = 0x1700;
/// The last spare number.
pub const SPARE_LAST: u16 = 0x1fff;
/// The UART read's immediate, `svc #0x1f01`, in test builds only (C19a;
/// kernel specification K92): the root server's boot monitor polls the
/// serial line with it. Block 0x1f, the last spare one, is held for test
/// builds. It is no call ([`is_call`]) and no method: the library, one
/// binary for both flavors, has no function for it, and `cargo xtask
/// check-production` refuses its encoding in the production image. A
/// production kernel faults on it, as a test kernel does unless the caller
/// is a thread of the root server's.
pub const TEST_UART_READ: u16 = 0x1f01;
/// From here every immediate is an unknown-system-call fault, whatever
/// the kernel's version.
pub const FAULT_FROM: u16 = 0x2000;
/// The test trap's immediate, `svc #0x7e57`, in test builds only: an alias
/// of the real calls, with x8 as its call number, plus the calls only tests
/// make (ADR 0036, rule 8). A production kernel faults on it, as on any
/// number from [`FAULT_FROM`], and `cargo xtask check-production` refuses
/// its encoding in the production image.
pub const TRAP: u16 = 0x7e57;

/// The block of a call number: the low byte of its interface's ADR 0070
/// number.
pub const fn block(n: u16) -> u8 {
    (n >> 8) as u8
}

/// The op of a call number: its method's number in its block's interface.
pub const fn op(n: u16) -> u8 {
    n as u8
}

/// The call number of `op` in the block of the interface numbered `iface`.
pub const fn number(iface: u16, op: u8) -> u16 {
    (iface & 0xff) << 8 | op as u16
}

/// Whether `n` is a real call number, one of [`call::ALL`].
pub const fn is_call(n: u16) -> bool {
    let mut i = 0;
    while i < call::ALL.len() {
        if call::ALL[i] == n {
            return true;
        }
        i += 1;
    }
    false
}

/// The ADR 0070 numbers of the `[kernel]` interfaces (ADR 0059, rule 1;
/// ADR 0070, rule 5), one per kind of kernel object, and the clock's,
/// which names no object (ADR 0051, rule 5). The table in ADR 0070 binds
/// each to its name, `aspis.kernel.<name>`.
pub mod iface {
    pub const ENDPOINT: u16 = 0x0100;
    pub const REPLY: u16 = 0x0101;
    pub const WAIT_SET: u16 = 0x0102;
    pub const EVENTCOUNT: u16 = 0x0103;
    pub const THREAD: u16 = 0x0104;
    pub const SCHED_CONTEXT: u16 = 0x0105;
    pub const SCHED_CONTROL: u16 = 0x0106;
    pub const CNODE: u16 = 0x0107;
    pub const UNTYPED: u16 = 0x0108;
    pub const ADDRESS_SPACE: u16 = 0x0109;
    pub const MEMORY: u16 = 0x010a;
    pub const PAGER_OBJECT: u16 = 0x010b;
    pub const JOB: u16 = 0x010c;
    pub const INTERRUPT_CONTROL: u16 = 0x010d;
    pub const INTERRUPT_HANDLER: u16 = 0x010e;
    pub const ITS_DEVICE: u16 = 0x010f;
    pub const LOG_RING: u16 = 0x0110;
    pub const BOOT_FRAMEBUFFER: u16 = 0x0111;
    pub const DEVICE_MEMORY: u16 = 0x0112;
    pub const JOB_MEMORY: u16 = 0x0113;
    pub const CLOCK: u16 = 0x0114;
    pub const DEVICE: u16 = 0x0115;
    pub const POWER: u16 = 0x0116;

    /// Every `[kernel]` interface, with its name after `aspis.kernel.`, in
    /// number order. The ITS device's has no methods: it exists so a slot
    /// can be typed as one and identify can name its kind.
    pub const ALL: [(u16, &str); 23] = [
        (ENDPOINT, "endpoint"),
        (REPLY, "reply"),
        (WAIT_SET, "wait_set"),
        (EVENTCOUNT, "eventcount"),
        (THREAD, "thread"),
        (SCHED_CONTEXT, "sched_context"),
        (SCHED_CONTROL, "sched_control"),
        (CNODE, "cnode"),
        (UNTYPED, "untyped"),
        (ADDRESS_SPACE, "address_space"),
        (MEMORY, "memory"),
        (PAGER_OBJECT, "pager_object"),
        (JOB, "job"),
        (INTERRUPT_CONTROL, "interrupt_control"),
        (INTERRUPT_HANDLER, "interrupt_handler"),
        (ITS_DEVICE, "its_device"),
        (LOG_RING, "log_ring"),
        (BOOT_FRAMEBUFFER, "boot_framebuffer"),
        (DEVICE_MEMORY, "device_memory"),
        (JOB_MEMORY, "job_memory"),
        (CLOCK, "clock"),
        (DEVICE, "device"),
        (POWER, "power"),
    ];
}

/// The system-call numbers (module docs). The comment on each gives the
/// test trap's number that is its alias, where one is.
pub mod call {
    // Block 0x00: aspis.kernel.endpoint (ADR 0054).
    /// send (trap 11).
    pub const ENDPOINT_SEND: u16 = 0x0001;
    /// nb_send (trap 12).
    pub const ENDPOINT_NB_SEND: u16 = 0x0002;
    /// call (trap 4).
    pub const ENDPOINT_CALL: u16 = 0x0003;
    /// recv (trap 5).
    pub const ENDPOINT_RECV: u16 = 0x0004;
    /// reply_recv (trap 10); the reply object is in x6.
    pub const ENDPOINT_REPLY_RECV: u16 = 0x0005;
    /// cancel_badged_sends (trap 13); long.
    pub const ENDPOINT_CANCEL_BADGED_SENDS: u16 = 0x0006;
    /// set_calls_only, 1.1: marks the endpoint for a passive server (C18).
    pub const ENDPOINT_SET_CALLS_ONLY: u16 = 0x0007;
    /// calls_only, 1.1.
    pub const ENDPOINT_CALLS_ONLY: u16 = 0x0008;

    // Block 0x01: aspis.kernel.reply.
    /// reply: seL4 MCS's send on the reply object, which is in x0 (trap 6
    /// keeps it in x6).
    pub const REPLY_REPLY: u16 = 0x0101;

    // Block 0x02: aspis.kernel.wait_set (ADR 0053, rule 4).
    /// add (trap 17).
    pub const WAIT_SET_ADD: u16 = 0x0201;
    /// remove (trap 18); long.
    pub const WAIT_SET_REMOVE: u16 = 0x0202;
    /// wait (trap 19).
    pub const WAIT_SET_WAIT: u16 = 0x0203;

    // Block 0x03: aspis.kernel.eventcount (ADR 0053).
    /// advance (trap 14).
    pub const EVENTCOUNT_ADVANCE: u16 = 0x0301;
    /// wait (trap 16).
    pub const EVENTCOUNT_WAIT: u16 = 0x0302;
    /// read (trap 15).
    pub const EVENTCOUNT_READ: u16 = 0x0303;

    // Block 0x04: aspis.kernel.thread (ADR 0051).
    /// cancel (trap 9).
    pub const THREAD_CANCEL: u16 = 0x0401;
    /// bind_eventcount (trap 20).
    pub const THREAD_BIND_EVENTCOUNT: u16 = 0x0402;
    /// unbind_eventcount (trap 21); long.
    pub const THREAD_UNBIND_EVENTCOUNT: u16 = 0x0403;
    /// set_ipc_buffer (trap 22); long.
    pub const THREAD_SET_IPC_BUFFER: u16 = 0x0404;
    /// yield, a `[static]` method (trap 1).
    pub const THREAD_YIELD: u16 = 0x0405;
    /// configure_space: a thread's root CNode and address space; long,
    /// with the restart mark (K23).
    pub const THREAD_CONFIGURE_SPACE: u16 = 0x0406;
    /// set_endpoint: a thread's fault or timeout endpoint; long.
    pub const THREAD_SET_ENDPOINT: u16 = 0x0407;
    /// set_priority.
    pub const THREAD_SET_PRIORITY: u16 = 0x0408;
    /// set_mcp: the maximum controlled priority.
    pub const THREAD_SET_MCP: u16 = 0x0409;
    /// bind_context: a scheduling context.
    pub const THREAD_BIND_CONTEXT: u16 = 0x040a;
    /// unbind_context.
    pub const THREAD_UNBIND_CONTEXT: u16 = 0x040b;
    /// suspend.
    pub const THREAD_SUSPEND: u16 = 0x040c;
    /// resume.
    pub const THREAD_RESUME: u16 = 0x040d;
    /// read_registers.
    pub const THREAD_READ_REGISTERS: u16 = 0x040e;
    /// write_registers.
    pub const THREAD_WRITE_REGISTERS: u16 = 0x040f;
    /// read_state, 1.1 (C70; ADR 0061, rule 3).
    pub const THREAD_READ_STATE: u16 = 0x0410;
    /// read_fp_registers, 1.1.
    pub const THREAD_READ_FP_REGISTERS: u16 = 0x0411;
    /// write_fp_registers, 1.1.
    pub const THREAD_WRITE_FP_REGISTERS: u16 = 0x0412;
    /// read_debug, 1.1: the hardware debug state (K70).
    pub const THREAD_READ_DEBUG: u16 = 0x0413;
    /// set_breakpoint, 1.1.
    pub const THREAD_SET_BREAKPOINT: u16 = 0x0414;
    /// set_watchpoint, 1.1.
    pub const THREAD_SET_WATCHPOINT: u16 = 0x0415;
    /// unset_breakpoint, 1.1: a breakpoint or a watchpoint.
    pub const THREAD_UNSET_BREAKPOINT: u16 = 0x0416;
    /// configure_single_stepping, 1.1.
    pub const THREAD_CONFIGURE_SINGLE_STEPPING: u16 = 0x0417;

    // Block 0x05: aspis.kernel.sched_context (ADR 0051), seL4 MCS's
    // SchedContext invocations that ASPIS has.
    /// bind: a thread.
    pub const SCHED_CONTEXT_BIND: u16 = 0x0501;
    /// unbind: from its thread.
    pub const SCHED_CONTEXT_UNBIND: u16 = 0x0502;
    /// unbind_object: from the thread named.
    pub const SCHED_CONTEXT_UNBIND_OBJECT: u16 = 0x0503;
    /// consumed: the counts its threads have used since it last read them,
    /// which it resets (seL4's `SchedContext_Consumed`).
    pub const SCHED_CONTEXT_CONSUMED: u16 = 0x0504;

    // Block 0x06: aspis.kernel.sched_control.
    /// configure: seL4's SchedControl_ConfigureFlags shape.
    pub const SCHED_CONTROL_CONFIGURE: u16 = 0x0601;

    // Block 0x07: aspis.kernel.cnode, the CNode invocations (ADR 0049).
    // copy_table is the library's, with no number of its own (K09).
    /// revoke (trap 7, which keeps a full-depth address); long.
    pub const CNODE_REVOKE: u16 = 0x0701;
    /// delete (trap 8, which keeps a full-depth address); long.
    pub const CNODE_DELETE: u16 = 0x0702;
    /// copy.
    pub const CNODE_COPY: u16 = 0x0703;
    /// mint.
    pub const CNODE_MINT: u16 = 0x0704;
    /// mutate.
    pub const CNODE_MUTATE: u16 = 0x0705;
    /// move.
    pub const CNODE_MOVE: u16 = 0x0706;
    /// identify (K75).
    pub const CNODE_IDENTIFY: u16 = 0x0707;

    // Block 0x08: aspis.kernel.untyped (ADR 0048).
    /// retype; long.
    pub const UNTYPED_RETYPE: u16 = 0x0801;
    /// make_memory (trap 34); long.
    pub const UNTYPED_MAKE_MEMORY: u16 = 0x0802;
    /// make_pager (trap 35); long.
    pub const UNTYPED_MAKE_PAGER: u16 = 0x0803;
    /// make_device_memory (trap 37); long.
    pub const UNTYPED_MAKE_DEVICE_MEMORY: u16 = 0x0804;

    // Block 0x09: aspis.kernel.address_space.
    /// unmap (trap 39); long.
    pub const ADDRESS_SPACE_UNMAP: u16 = 0x0901;
    /// list (trap 40).
    pub const ADDRESS_SPACE_LIST: u16 = 0x0902;
    /// word_wait, `[static]` (trap 49).
    pub const ADDRESS_SPACE_WORD_WAIT: u16 = 0x0903;
    /// word_wake, `[static]` (trap 50).
    pub const ADDRESS_SPACE_WORD_WAKE: u16 = 0x0904;
    /// read_memory, 1.1 (C70; ADR 0061, rule 3).
    pub const ADDRESS_SPACE_READ_MEMORY: u16 = 0x0905;
    /// write_memory, 1.1.
    pub const ADDRESS_SPACE_WRITE_MEMORY: u16 = 0x0906;

    // Block 0x0a: aspis.kernel.memory (ADR 0057).
    /// map (trap 38), device_memory's map too.
    pub const MEMORY_MAP: u16 = 0x0a01;
    /// clone (trap 41); long.
    pub const MEMORY_CLONE: u16 = 0x0a02;
    /// decommit (trap 42); long.
    pub const MEMORY_DECOMMIT: u16 = 0x0a03;
    /// info (trap 51), pager_object's info too.
    pub const MEMORY_INFO: u16 = 0x0a04;

    // Block 0x0b: aspis.kernel.pager_object (ADR 0057, rules 5 and 6).
    /// derive (trap 36).
    pub const PAGER_OBJECT_DERIVE: u16 = 0x0b01;
    /// supply (trap 43).
    pub const PAGER_OBJECT_SUPPLY: u16 = 0x0b02;
    /// fail (trap 44).
    pub const PAGER_OBJECT_FAIL: u16 = 0x0b03;
    /// read_ahead (trap 45).
    pub const PAGER_OBJECT_READ_AHEAD: u16 = 0x0b04;
    /// query (trap 46).
    pub const PAGER_OBJECT_QUERY: u16 = 0x0b05;
    /// clean (trap 47).
    pub const PAGER_OBJECT_CLEAN: u16 = 0x0b06;
    /// evict (trap 48).
    pub const PAGER_OBJECT_EVICT: u16 = 0x0b07;

    // Block 0x0c: aspis.kernel.job (ADR 0058). Op = trap - 79.
    /// make_child (trap 80).
    pub const JOB_MAKE_CHILD: u16 = 0x0c01;
    /// carve (trap 81).
    pub const JOB_CARVE: u16 = 0x0c02;
    /// lend (trap 82): job's lend and lend_memory, and job_memory's.
    pub const JOB_LEND: u16 = 0x0c03;
    /// take_back (trap 83), job_memory's too.
    pub const JOB_TAKE_BACK: u16 = 0x0c04;
    /// list_pieces (trap 84), job_memory's too.
    pub const JOB_LIST_PIECES: u16 = 0x0c05;
    /// give_device (trap 85).
    pub const JOB_GIVE_DEVICE: u16 = 0x0c06;
    /// set_limit (trap 86).
    pub const JOB_SET_LIMIT: u16 = 0x0c07;
    /// set_share (trap 87).
    pub const JOB_SET_SHARE: u16 = 0x0c08;
    /// set_memory_endpoint (trap 88).
    pub const JOB_SET_MEMORY_ENDPOINT: u16 = 0x0c09;
    /// stop (trap 89); refuses the caller's own job (K23).
    pub const JOB_STOP: u16 = 0x0c0a;
    /// resume (trap 90).
    pub const JOB_RESUME: u16 = 0x0c0b;
    /// end (trap 91); refuses the caller's own job (K23).
    pub const JOB_END: u16 = 0x0c0c;
    /// list_threads (trap 92).
    pub const JOB_LIST_THREADS: u16 = 0x0c0d;
    /// list_children (trap 93).
    pub const JOB_LIST_CHILDREN: u16 = 0x0c0e;
    /// info (trap 94), job_memory's too.
    pub const JOB_INFO: u16 = 0x0c0f;
    /// derive_memory (trap 95).
    pub const JOB_DERIVE_MEMORY: u16 = 0x0c10;
    /// answer (trap 96, MEM_ANSWER), job_memory's too.
    pub const JOB_ANSWER: u16 = 0x0c11;
    /// owns (trap 97).
    pub const JOB_OWNS: u16 = 0x0c12;
    /// give_root (trap 98), job_memory's too.
    pub const JOB_GIVE_ROOT: u16 = 0x0c13;

    // Block 0x0d: aspis.kernel.interrupt_control (ADR 0055).
    /// get (trap 64).
    pub const INTERRUPT_CONTROL_GET: u16 = 0x0d01;
    /// msi_alloc (trap 69); long.
    pub const INTERRUPT_CONTROL_MSI_ALLOC: u16 = 0x0d02;
    /// its_setup (trap 71); long.
    pub const INTERRUPT_CONTROL_ITS_SETUP: u16 = 0x0d03;

    // Block 0x0e: aspis.kernel.interrupt_handler (ADR 0055).
    /// ack (trap 65).
    pub const INTERRUPT_HANDLER_ACK: u16 = 0x0e01;
    /// set_eventcount (trap 66); long.
    pub const INTERRUPT_HANDLER_SET_EVENTCOUNT: u16 = 0x0e02;
    /// clear (trap 67); long.
    pub const INTERRUPT_HANDLER_CLEAR: u16 = 0x0e03;

    // Block 0x0f, aspis.kernel.its_device, has no calls.

    // Block 0x10: aspis.kernel.log_ring (ADR 0042, rule 5).
    /// read: one record into the caller's IPC buffer.
    pub const LOG_RING_READ: u16 = 0x1001;
    /// wait: for the ring's event count to pass a value.
    pub const LOG_RING_WAIT: u16 = 0x1002;
    /// write, 1.1: one record, its text in the caller's IPC buffer.
    pub const LOG_RING_WRITE: u16 = 0x1003;

    // Block 0x11: aspis.kernel.boot_framebuffer (ADR 0042, rule 6; C24).
    /// claim: the console's state into the caller's IPC buffer.
    pub const BOOT_FRAMEBUFFER_CLAIM: u16 = 0x1101;
    /// retire.
    pub const BOOT_FRAMEBUFFER_RETIRE: u16 = 0x1102;
    /// state.
    pub const BOOT_FRAMEBUFFER_STATE: u16 = 0x1103;
    /// info.
    pub const BOOT_FRAMEBUFFER_INFO: u16 = 0x1104;

    // Block 0x12, aspis.kernel.device_memory, and block 0x13,
    // aspis.kernel.job_memory, have none: their methods are memory's and
    // job's calls. Block 0x14, aspis.kernel.clock, has none: the library
    // runs it.

    // Block 0x15: aspis.kernel.device (ADR 0075; C20a). The first three take
    // device control, info either kind, and the rest a device.
    /// setup: the SMMUv3's; long.
    pub const DEVICE_SETUP: u16 = 0x1501;
    /// make_device; long.
    pub const DEVICE_MAKE_DEVICE: u16 = 0x1502;
    /// narrow.
    pub const DEVICE_NARROW: u16 = 0x1503;
    /// info.
    pub const DEVICE_INFO: u16 = 0x1504;
    /// map; long.
    pub const DEVICE_MAP: u16 = 0x1505;
    /// unmap; long.
    pub const DEVICE_UNMAP: u16 = 0x1506;
    /// resolve.
    pub const DEVICE_RESOLVE: u16 = 0x1507;
    /// faults.
    pub const DEVICE_FAULTS: u16 = 0x1508;
    /// msi_alloc; long.
    pub const DEVICE_MSI_ALLOC: u16 = 0x1509;

    // Block 0x16: aspis.kernel.power (ADR 0081; C72). Neither returns, unless
    // it is refused.
    /// system_off.
    pub const POWER_SYSTEM_OFF: u16 = 0x1601;
    /// system_reset.
    pub const POWER_SYSTEM_RESET: u16 = 0x1602;

    /// Every call number, in number order.
    pub const ALL: [u16; 114] = [
        ENDPOINT_SEND,
        ENDPOINT_NB_SEND,
        ENDPOINT_CALL,
        ENDPOINT_RECV,
        ENDPOINT_REPLY_RECV,
        ENDPOINT_CANCEL_BADGED_SENDS,
        ENDPOINT_SET_CALLS_ONLY,
        ENDPOINT_CALLS_ONLY,
        REPLY_REPLY,
        WAIT_SET_ADD,
        WAIT_SET_REMOVE,
        WAIT_SET_WAIT,
        EVENTCOUNT_ADVANCE,
        EVENTCOUNT_WAIT,
        EVENTCOUNT_READ,
        THREAD_CANCEL,
        THREAD_BIND_EVENTCOUNT,
        THREAD_UNBIND_EVENTCOUNT,
        THREAD_SET_IPC_BUFFER,
        THREAD_YIELD,
        THREAD_CONFIGURE_SPACE,
        THREAD_SET_ENDPOINT,
        THREAD_SET_PRIORITY,
        THREAD_SET_MCP,
        THREAD_BIND_CONTEXT,
        THREAD_UNBIND_CONTEXT,
        THREAD_SUSPEND,
        THREAD_RESUME,
        THREAD_READ_REGISTERS,
        THREAD_WRITE_REGISTERS,
        THREAD_READ_STATE,
        THREAD_READ_FP_REGISTERS,
        THREAD_WRITE_FP_REGISTERS,
        THREAD_READ_DEBUG,
        THREAD_SET_BREAKPOINT,
        THREAD_SET_WATCHPOINT,
        THREAD_UNSET_BREAKPOINT,
        THREAD_CONFIGURE_SINGLE_STEPPING,
        SCHED_CONTEXT_BIND,
        SCHED_CONTEXT_UNBIND,
        SCHED_CONTEXT_UNBIND_OBJECT,
        SCHED_CONTEXT_CONSUMED,
        SCHED_CONTROL_CONFIGURE,
        CNODE_REVOKE,
        CNODE_DELETE,
        CNODE_COPY,
        CNODE_MINT,
        CNODE_MUTATE,
        CNODE_MOVE,
        CNODE_IDENTIFY,
        UNTYPED_RETYPE,
        UNTYPED_MAKE_MEMORY,
        UNTYPED_MAKE_PAGER,
        UNTYPED_MAKE_DEVICE_MEMORY,
        ADDRESS_SPACE_UNMAP,
        ADDRESS_SPACE_LIST,
        ADDRESS_SPACE_WORD_WAIT,
        ADDRESS_SPACE_WORD_WAKE,
        ADDRESS_SPACE_READ_MEMORY,
        ADDRESS_SPACE_WRITE_MEMORY,
        MEMORY_MAP,
        MEMORY_CLONE,
        MEMORY_DECOMMIT,
        MEMORY_INFO,
        PAGER_OBJECT_DERIVE,
        PAGER_OBJECT_SUPPLY,
        PAGER_OBJECT_FAIL,
        PAGER_OBJECT_READ_AHEAD,
        PAGER_OBJECT_QUERY,
        PAGER_OBJECT_CLEAN,
        PAGER_OBJECT_EVICT,
        JOB_MAKE_CHILD,
        JOB_CARVE,
        JOB_LEND,
        JOB_TAKE_BACK,
        JOB_LIST_PIECES,
        JOB_GIVE_DEVICE,
        JOB_SET_LIMIT,
        JOB_SET_SHARE,
        JOB_SET_MEMORY_ENDPOINT,
        JOB_STOP,
        JOB_RESUME,
        JOB_END,
        JOB_LIST_THREADS,
        JOB_LIST_CHILDREN,
        JOB_INFO,
        JOB_DERIVE_MEMORY,
        JOB_ANSWER,
        JOB_OWNS,
        JOB_GIVE_ROOT,
        INTERRUPT_CONTROL_GET,
        INTERRUPT_CONTROL_MSI_ALLOC,
        INTERRUPT_CONTROL_ITS_SETUP,
        INTERRUPT_HANDLER_ACK,
        INTERRUPT_HANDLER_SET_EVENTCOUNT,
        INTERRUPT_HANDLER_CLEAR,
        LOG_RING_READ,
        LOG_RING_WAIT,
        LOG_RING_WRITE,
        BOOT_FRAMEBUFFER_CLAIM,
        BOOT_FRAMEBUFFER_RETIRE,
        BOOT_FRAMEBUFFER_STATE,
        BOOT_FRAMEBUFFER_INFO,
        DEVICE_SETUP,
        DEVICE_MAKE_DEVICE,
        DEVICE_NARROW,
        DEVICE_INFO,
        DEVICE_MAP,
        DEVICE_UNMAP,
        DEVICE_RESOLVE,
        DEVICE_FAULTS,
        DEVICE_MSI_ALLOC,
        POWER_SYSTEM_OFF,
        POWER_SYSTEM_RESET,
    ];
}

/// How the library makes a method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Impl {
    /// One system call, of this number.
    Call(u16),
    /// The library's own code, which makes no call or several:
    /// `cnode/copy_table` (K09) and the clock's conversions, which run at
    /// EL0 (ADR 0051, rule 5).
    Library,
    /// Nothing yet: the interface's kernel object is the named chunk's,
    /// and the interface has no published minor. The library's entry table
    /// leaves the interface out until then. No method is today.
    Unbuilt(&'static str),
}

/// One method of a `[kernel]` interface major.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Method {
    /// The interface's ADR 0070 number ([`iface`]).
    pub interface: u16,
    /// The interface's major.
    pub major: u16,
    /// The method's number, `@n` in its IDL file.
    pub method: u16,
    /// The method's name in its IDL file.
    pub name: &'static str,
    /// How the library makes it.
    pub implementation: Impl,
}

const fn m(interface: u16, method: u16, name: &'static str, implementation: Impl) -> Method {
    Method {
        interface,
        major: 1,
        method,
        name,
        implementation,
    }
}

use Impl::{Call, Library};
use call::*;
use iface::*;

/// Every method of every `[kernel]` interface major, by interface and
/// method number (module docs).
pub const METHODS: &[Method] = &[
    m(ENDPOINT, 1, "send", Call(ENDPOINT_SEND)),
    m(ENDPOINT, 2, "nb_send", Call(ENDPOINT_NB_SEND)),
    m(ENDPOINT, 3, "call", Call(ENDPOINT_CALL)),
    m(ENDPOINT, 4, "recv", Call(ENDPOINT_RECV)),
    m(ENDPOINT, 5, "reply_recv", Call(ENDPOINT_REPLY_RECV)),
    m(
        ENDPOINT,
        6,
        "cancel_badged_sends",
        Call(ENDPOINT_CANCEL_BADGED_SENDS),
    ),
    m(ENDPOINT, 7, "set_calls_only", Call(ENDPOINT_SET_CALLS_ONLY)),
    m(ENDPOINT, 8, "calls_only", Call(ENDPOINT_CALLS_ONLY)),
    m(REPLY, 1, "reply", Call(REPLY_REPLY)),
    m(WAIT_SET, 1, "add", Call(WAIT_SET_ADD)),
    m(WAIT_SET, 2, "remove", Call(WAIT_SET_REMOVE)),
    m(WAIT_SET, 3, "wait", Call(WAIT_SET_WAIT)),
    m(EVENTCOUNT, 1, "advance", Call(EVENTCOUNT_ADVANCE)),
    m(EVENTCOUNT, 2, "wait", Call(EVENTCOUNT_WAIT)),
    m(EVENTCOUNT, 3, "read", Call(EVENTCOUNT_READ)),
    m(THREAD, 1, "cancel", Call(THREAD_CANCEL)),
    m(THREAD, 2, "bind_eventcount", Call(THREAD_BIND_EVENTCOUNT)),
    m(
        THREAD,
        3,
        "unbind_eventcount",
        Call(THREAD_UNBIND_EVENTCOUNT),
    ),
    m(THREAD, 4, "set_ipc_buffer", Call(THREAD_SET_IPC_BUFFER)),
    m(THREAD, 5, "yield", Call(THREAD_YIELD)),
    m(THREAD, 6, "configure_space", Call(THREAD_CONFIGURE_SPACE)),
    m(THREAD, 7, "set_endpoint", Call(THREAD_SET_ENDPOINT)),
    m(THREAD, 8, "set_priority", Call(THREAD_SET_PRIORITY)),
    m(THREAD, 9, "set_mcp", Call(THREAD_SET_MCP)),
    m(THREAD, 10, "bind_context", Call(THREAD_BIND_CONTEXT)),
    m(THREAD, 11, "unbind_context", Call(THREAD_UNBIND_CONTEXT)),
    m(THREAD, 12, "suspend", Call(THREAD_SUSPEND)),
    m(THREAD, 13, "resume", Call(THREAD_RESUME)),
    m(THREAD, 14, "read_registers", Call(THREAD_READ_REGISTERS)),
    m(THREAD, 15, "write_registers", Call(THREAD_WRITE_REGISTERS)),
    // Minor 1.1 (C70).
    m(THREAD, 16, "read_state", Call(THREAD_READ_STATE)),
    m(
        THREAD,
        17,
        "read_fp_registers",
        Call(THREAD_READ_FP_REGISTERS),
    ),
    m(
        THREAD,
        18,
        "write_fp_registers",
        Call(THREAD_WRITE_FP_REGISTERS),
    ),
    m(THREAD, 19, "read_debug", Call(THREAD_READ_DEBUG)),
    m(THREAD, 20, "set_breakpoint", Call(THREAD_SET_BREAKPOINT)),
    m(THREAD, 21, "set_watchpoint", Call(THREAD_SET_WATCHPOINT)),
    m(
        THREAD,
        22,
        "unset_breakpoint",
        Call(THREAD_UNSET_BREAKPOINT),
    ),
    m(
        THREAD,
        23,
        "configure_single_stepping",
        Call(THREAD_CONFIGURE_SINGLE_STEPPING),
    ),
    m(SCHED_CONTEXT, 1, "bind", Call(SCHED_CONTEXT_BIND)),
    m(SCHED_CONTEXT, 2, "unbind", Call(SCHED_CONTEXT_UNBIND)),
    m(
        SCHED_CONTEXT,
        3,
        "unbind_object",
        Call(SCHED_CONTEXT_UNBIND_OBJECT),
    ),
    m(SCHED_CONTEXT, 4, "consumed", Call(SCHED_CONTEXT_CONSUMED)),
    m(SCHED_CONTROL, 1, "configure", Call(SCHED_CONTROL_CONFIGURE)),
    m(CNODE, 1, "revoke", Call(CNODE_REVOKE)),
    m(CNODE, 2, "delete", Call(CNODE_DELETE)),
    m(CNODE, 3, "copy", Call(CNODE_COPY)),
    m(CNODE, 4, "mint", Call(CNODE_MINT)),
    m(CNODE, 5, "mutate", Call(CNODE_MUTATE)),
    m(CNODE, 6, "move", Call(CNODE_MOVE)),
    m(CNODE, 7, "identify", Call(CNODE_IDENTIFY)),
    m(CNODE, 8, "copy_table", Library),
    m(UNTYPED, 1, "retype", Call(UNTYPED_RETYPE)),
    m(UNTYPED, 2, "make_memory", Call(UNTYPED_MAKE_MEMORY)),
    m(UNTYPED, 3, "make_pager", Call(UNTYPED_MAKE_PAGER)),
    m(
        UNTYPED,
        4,
        "make_device_memory",
        Call(UNTYPED_MAKE_DEVICE_MEMORY),
    ),
    m(ADDRESS_SPACE, 1, "unmap", Call(ADDRESS_SPACE_UNMAP)),
    m(ADDRESS_SPACE, 2, "list", Call(ADDRESS_SPACE_LIST)),
    m(ADDRESS_SPACE, 3, "word_wait", Call(ADDRESS_SPACE_WORD_WAIT)),
    m(ADDRESS_SPACE, 4, "word_wake", Call(ADDRESS_SPACE_WORD_WAKE)),
    // Minor 1.1 (C70).
    m(
        ADDRESS_SPACE,
        5,
        "read_memory",
        Call(ADDRESS_SPACE_READ_MEMORY),
    ),
    m(
        ADDRESS_SPACE,
        6,
        "write_memory",
        Call(ADDRESS_SPACE_WRITE_MEMORY),
    ),
    m(MEMORY, 1, "map", Call(MEMORY_MAP)),
    m(MEMORY, 2, "clone", Call(MEMORY_CLONE)),
    m(MEMORY, 3, "decommit", Call(MEMORY_DECOMMIT)),
    m(MEMORY, 4, "info", Call(MEMORY_INFO)),
    m(PAGER_OBJECT, 1, "derive", Call(PAGER_OBJECT_DERIVE)),
    m(PAGER_OBJECT, 2, "supply", Call(PAGER_OBJECT_SUPPLY)),
    m(PAGER_OBJECT, 3, "fail", Call(PAGER_OBJECT_FAIL)),
    m(PAGER_OBJECT, 4, "read_ahead", Call(PAGER_OBJECT_READ_AHEAD)),
    m(PAGER_OBJECT, 5, "query", Call(PAGER_OBJECT_QUERY)),
    m(PAGER_OBJECT, 6, "clean", Call(PAGER_OBJECT_CLEAN)),
    m(PAGER_OBJECT, 7, "evict", Call(PAGER_OBJECT_EVICT)),
    m(PAGER_OBJECT, 8, "info", Call(MEMORY_INFO)),
    m(JOB, 1, "make_child", Call(JOB_MAKE_CHILD)),
    m(JOB, 2, "carve", Call(JOB_CARVE)),
    m(JOB, 3, "lend", Call(JOB_LEND)),
    m(JOB, 4, "take_back", Call(JOB_TAKE_BACK)),
    m(JOB, 5, "list_pieces", Call(JOB_LIST_PIECES)),
    m(JOB, 6, "give_device", Call(JOB_GIVE_DEVICE)),
    m(JOB, 7, "set_limit", Call(JOB_SET_LIMIT)),
    m(JOB, 8, "set_share", Call(JOB_SET_SHARE)),
    m(JOB, 9, "set_memory_endpoint", Call(JOB_SET_MEMORY_ENDPOINT)),
    m(JOB, 10, "stop", Call(JOB_STOP)),
    m(JOB, 11, "resume", Call(JOB_RESUME)),
    m(JOB, 12, "end", Call(JOB_END)),
    m(JOB, 13, "list_threads", Call(JOB_LIST_THREADS)),
    m(JOB, 14, "list_children", Call(JOB_LIST_CHILDREN)),
    m(JOB, 15, "info", Call(JOB_INFO)),
    m(JOB, 16, "derive_memory", Call(JOB_DERIVE_MEMORY)),
    m(JOB, 17, "answer", Call(JOB_ANSWER)),
    m(JOB, 18, "owns", Call(JOB_OWNS)),
    m(JOB, 19, "give_root", Call(JOB_GIVE_ROOT)),
    // JOB_LEND's target, the receiving job, may be a job or job memory:
    // one method per kind (kernel specification, "The private
    // ABI").
    m(JOB, 20, "lend_memory", Call(JOB_LEND)),
    m(INTERRUPT_CONTROL, 1, "get", Call(INTERRUPT_CONTROL_GET)),
    m(
        INTERRUPT_CONTROL,
        2,
        "msi_alloc",
        Call(INTERRUPT_CONTROL_MSI_ALLOC),
    ),
    m(
        INTERRUPT_CONTROL,
        3,
        "its_setup",
        Call(INTERRUPT_CONTROL_ITS_SETUP),
    ),
    m(INTERRUPT_HANDLER, 1, "ack", Call(INTERRUPT_HANDLER_ACK)),
    m(
        INTERRUPT_HANDLER,
        2,
        "set_eventcount",
        Call(INTERRUPT_HANDLER_SET_EVENTCOUNT),
    ),
    m(INTERRUPT_HANDLER, 3, "clear", Call(INTERRUPT_HANDLER_CLEAR)),
    m(LOG_RING, 1, "read", Call(LOG_RING_READ)),
    m(LOG_RING, 2, "wait", Call(LOG_RING_WAIT)),
    m(LOG_RING, 3, "write", Call(LOG_RING_WRITE)),
    m(BOOT_FRAMEBUFFER, 1, "claim", Call(BOOT_FRAMEBUFFER_CLAIM)),
    m(BOOT_FRAMEBUFFER, 2, "retire", Call(BOOT_FRAMEBUFFER_RETIRE)),
    m(BOOT_FRAMEBUFFER, 3, "state", Call(BOOT_FRAMEBUFFER_STATE)),
    m(BOOT_FRAMEBUFFER, 4, "info", Call(BOOT_FRAMEBUFFER_INFO)),
    m(DEVICE_MEMORY, 1, "map", Call(MEMORY_MAP)),
    m(JOB_MEMORY, 1, "lend", Call(JOB_LEND)),
    m(JOB_MEMORY, 2, "lend_memory", Call(JOB_LEND)),
    m(JOB_MEMORY, 3, "take_back", Call(JOB_TAKE_BACK)),
    m(JOB_MEMORY, 4, "list_pieces", Call(JOB_LIST_PIECES)),
    m(JOB_MEMORY, 5, "info", Call(JOB_INFO)),
    m(JOB_MEMORY, 6, "answer", Call(JOB_ANSWER)),
    m(JOB_MEMORY, 7, "give_root", Call(JOB_GIVE_ROOT)),
    m(CLOCK, 1, "now", Library),
    m(CLOCK, 2, "frequency", Library),
    m(CLOCK, 3, "to_counts", Library),
    m(CLOCK, 4, "to_nanos", Library),
    m(CLOCK, 5, "deadline_after", Library),
    m(DEVICE, 1, "setup", Call(DEVICE_SETUP)),
    m(DEVICE, 2, "make_device", Call(DEVICE_MAKE_DEVICE)),
    m(DEVICE, 3, "narrow", Call(DEVICE_NARROW)),
    m(DEVICE, 4, "info", Call(DEVICE_INFO)),
    m(DEVICE, 5, "map", Call(DEVICE_MAP)),
    m(DEVICE, 6, "unmap", Call(DEVICE_UNMAP)),
    m(DEVICE, 7, "resolve", Call(DEVICE_RESOLVE)),
    m(DEVICE, 8, "faults", Call(DEVICE_FAULTS)),
    m(DEVICE, 9, "msi_alloc", Call(DEVICE_MSI_ALLOC)),
    m(POWER, 1, "system_off", Call(POWER_SYSTEM_OFF)),
    m(POWER, 2, "system_reset", Call(POWER_SYSTEM_RESET)),
];

/// The method `method` of major `major` of the interface numbered
/// `interface`, if [`METHODS`] has it.
pub const fn method(interface: u16, major: u16, method: u16) -> Option<&'static Method> {
    let mut i = 0;
    while i < METHODS.len() {
        let r = &METHODS[i];
        if r.interface == interface && r.major == major && r.method == method {
            return Some(r);
        }
        i += 1;
    }
    None
}

/// The statuses a system call may return, as the methods it serves on one
/// interface declare them in their IDL (kernel specification K30). The
/// library returns any other status as `aspis.rpc`'s `internal`
/// (`kinterface::status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Declared {
    /// The call's number ([`call`]).
    pub call: u16,
    /// The interface of the methods ([`iface`]). A call that serves
    /// methods on several interfaces, as `memory/map` and
    /// `device_memory/map` do, has a row for each; the kernel can't tell
    /// which stub made the call, so `cargo xtask idl` requires the rows of
    /// one call to agree.
    pub interface: u16,
    /// Bit c for each error code c that every one of the methods lists in
    /// its `error(...)`: their `ERRORS` masks, ANDed.
    pub errors: u64,
    /// Whether every one of the methods takes a `deadline`, so may end
    /// canceled (1) or timed out (2), which the library maps to
    /// `aspis.rpc`'s results.
    pub waits: bool,
}

mod declared;
pub use declared::DECLARED;

/// The rows of [`DECLARED`] for call `n`: one per interface whose methods
/// it serves, none if `n` isn't a call.
///
/// `cargo xtask idl` generates the table from the `[kernel]` interfaces,
/// and keeps it current. A test kernel checks, as each system call
/// returns to EL0, that its status is ok, a wait's end the call declares,
/// or one the library maps to a typed error, and fails the test run if
/// not (`kinterface::status::allowed`; `kernel/src/testing/status.rs`).
pub fn declared(n: u16) -> &'static [Declared] {
    let first = DECLARED.partition_point(|d| d.call < n);
    let end = DECLARED.partition_point(|d| d.call <= n);
    &DECLARED[first..end]
}

/// The rights bits of [`NEEDS`]: ADR 0049, rule 2's, as kcap's
/// `Rights` and the IDL's `rights` flags number them.
pub mod rights {
    pub const READ: u8 = 1;
    pub const WRITE: u8 = 2;
    pub const GRANT: u8 = 4;
    pub const GRANT_REPLY: u8 = 8;
    pub const ALL: u8 = READ | WRITE | GRANT | GRANT_REPLY;
}

/// The rights a method needs on its target capability, which the kernel
/// checks (kernel specification, "Rights by object type"; ADR 0049, rule
/// 2): its interface's number, the method's name, and the rights. A
/// method not listed needs none: it is `[static]`, or its kind carries no
/// rights, as CNodes, untyped memory, scheduling objects, interrupt
/// objects, job memory, devices, device control and power don't, or it needs
/// none of a kind that has them (a reply, a pager object, a memory object's
/// `info`).
///
/// `cargo xtask idl` checks each `[kernel]` method's `[requires(...)]`
/// against this table, and an in-QEMU test calls each listed method
/// through a capability without its rights, which the kernel refuses with
/// "missing right" (`kernel/src/syscall/path_tests.rs`).
pub const NEEDS: &[(u16, &str, u8)] = {
    use rights::{ALL, READ, WRITE};
    &[
        (ENDPOINT, "send", WRITE),
        (ENDPOINT, "nb_send", WRITE),
        (ENDPOINT, "call", WRITE),
        (ENDPOINT, "recv", READ),
        (ENDPOINT, "reply_recv", READ),
        (ENDPOINT, "cancel_badged_sends", ALL),
        (ENDPOINT, "set_calls_only", ALL),
        (ENDPOINT, "calls_only", READ),
        (WAIT_SET, "add", WRITE),
        (WAIT_SET, "remove", WRITE),
        (WAIT_SET, "wait", READ),
        (EVENTCOUNT, "advance", WRITE),
        (EVENTCOUNT, "wait", READ),
        (EVENTCOUNT, "read", READ),
        (THREAD, "cancel", WRITE),
        (THREAD, "bind_eventcount", WRITE),
        (THREAD, "unbind_eventcount", WRITE),
        (THREAD, "set_ipc_buffer", WRITE),
        (THREAD, "configure_space", WRITE),
        (THREAD, "set_endpoint", WRITE),
        (THREAD, "set_priority", WRITE),
        (THREAD, "set_mcp", WRITE),
        (THREAD, "bind_context", WRITE),
        (THREAD, "unbind_context", WRITE),
        (THREAD, "suspend", WRITE),
        (THREAD, "resume", WRITE),
        (THREAD, "read_registers", READ),
        (THREAD, "write_registers", WRITE),
        (THREAD, "read_state", READ),
        (THREAD, "read_fp_registers", READ),
        (THREAD, "write_fp_registers", WRITE),
        (THREAD, "read_debug", READ),
        (THREAD, "set_breakpoint", WRITE),
        (THREAD, "set_watchpoint", WRITE),
        (THREAD, "unset_breakpoint", WRITE),
        (THREAD, "configure_single_stepping", WRITE),
        (ADDRESS_SPACE, "unmap", WRITE),
        (ADDRESS_SPACE, "list", READ),
        (ADDRESS_SPACE, "read_memory", READ),
        (ADDRESS_SPACE, "write_memory", WRITE),
        (MEMORY, "map", READ),
        (MEMORY, "clone", READ),
        (MEMORY, "decommit", WRITE),
        (DEVICE_MEMORY, "map", READ),
        (JOB, "make_child", WRITE),
        (JOB, "carve", WRITE),
        (JOB, "lend", WRITE),
        (JOB, "take_back", WRITE),
        (JOB, "list_pieces", READ),
        (JOB, "give_device", WRITE),
        (JOB, "set_limit", WRITE),
        (JOB, "set_share", WRITE),
        (JOB, "set_memory_endpoint", WRITE),
        (JOB, "stop", WRITE),
        (JOB, "resume", WRITE),
        (JOB, "end", WRITE),
        (JOB, "list_threads", READ),
        (JOB, "list_children", READ),
        (JOB, "info", READ),
        (JOB, "derive_memory", WRITE),
        (JOB, "answer", WRITE),
        (JOB, "owns", READ),
        (JOB, "give_root", WRITE),
        (JOB, "lend_memory", WRITE),
        (LOG_RING, "read", READ),
        (LOG_RING, "wait", READ),
        (LOG_RING, "write", WRITE),
        (BOOT_FRAMEBUFFER, "claim", WRITE),
        (BOOT_FRAMEBUFFER, "retire", WRITE),
        (BOOT_FRAMEBUFFER, "state", READ),
        (BOOT_FRAMEBUFFER, "info", READ),
    ]
};

/// The rights method `name` of the interface numbered `interface` needs
/// on its target ([`NEEDS`]): 0 for none.
pub fn needs(interface: u16, name: &str) -> u8 {
    NEEDS
        .iter()
        .find(|(i, n, _)| *i == interface && *n == name)
        .map_or(0, |r| r.2)
}

/// The kind codes: the kernel's capability tags (module docs; kernel
/// specification K75). Tag 6, a zombie, tag 22, an ITS table, and tag 26, an
/// SMMU table, are never reported: identify reports a zombie as
/// [`kind::NULL`], and no lookup reaches the hardware's tables.
pub mod kind {
    /// An empty slot, or a zombie.
    pub const NULL: u8 = 0;
    pub const UNTYPED: u8 = 1;
    pub const CNODE: u8 = 2;
    /// A frame. It has no interface (ADR 0070, rule 5), so the library
    /// reports its public kind as 0, and retype can't make one through the ABI.
    pub const FRAME: u8 = 3;
    pub const ADDRESS_SPACE: u8 = 4;
    pub const ENDPOINT: u8 = 5;
    pub const THREAD: u8 = 7;
    pub const SCHED_CONTEXT: u8 = 8;
    pub const SCHED_CONTROL: u8 = 9;
    pub const REPLY: u8 = 10;
    pub const EVENTCOUNT: u8 = 11;
    pub const WAIT_SET: u8 = 12;
    pub const MEMORY_OBJECT: u8 = 13;
    pub const PAGER: u8 = 14;
    pub const DEVICE_MEMORY: u8 = 15;
    pub const JOB: u8 = 16;
    pub const JOB_MEMORY: u8 = 17;
    pub const LOG_RING: u8 = 18;
    pub const BOOT_FRAMEBUFFER: u8 = 19;
    pub const IRQ_CONTROL: u8 = 20;
    pub const IRQ_HANDLER: u8 = 21;
    pub const ITS_DEVICE: u8 = 23;
    /// Device control and a device, two kinds of one interface.
    pub const DEVICE_CONTROL: u8 = 24;
    pub const DEVICE: u8 = 25;
    pub const POWER: u8 = 27;

    /// Every code identify may report, in number order.
    pub const ALL: [u8; 25] = [
        NULL,
        UNTYPED,
        CNODE,
        FRAME,
        ADDRESS_SPACE,
        ENDPOINT,
        THREAD,
        SCHED_CONTEXT,
        SCHED_CONTROL,
        REPLY,
        EVENTCOUNT,
        WAIT_SET,
        MEMORY_OBJECT,
        PAGER,
        DEVICE_MEMORY,
        JOB,
        JOB_MEMORY,
        LOG_RING,
        BOOT_FRAMEBUFFER,
        IRQ_CONTROL,
        IRQ_HANDLER,
        ITS_DEVICE,
        DEVICE_CONTROL,
        DEVICE,
        POWER,
    ];
}
