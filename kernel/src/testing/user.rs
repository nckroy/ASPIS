// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The EL0 programs the in-QEMU tests run (test builds only).
//!
//! They are assembled into one position-independent blob in read-only
//! data, which the kernel never executes: a test copies the blob into a
//! frame and maps it read-only and executable in the thread's address space
//! (`crate::sched::testkit`). The blob starts with a marker that `cargo
//! xtask check-production` looks for, so production images can't hold it.
//! Each program reaches the kernel only through the test trap
//! ([`super::trap`]), takes its arguments in x0 to x7, as the test writes
//! them, and needs no stack. The IPC programs use K28's registers
//! (`kipc::msg::regs`). C17a's two are the exceptions: `library_calls`
//! makes its calls through the kernel interface library's functions,
//! which use the stack page, and `svc_real` makes a real call's `svc` from
//! outside the library.

use core::arch::global_asm;

/// The fp program's lines for each of v0 to v31: `fill` sets the register
/// to x3, and `check` compares both its halves with x3; each then adds 1 to
/// x3.
macro_rules! each_v {
    (fill) => {
        each_v!(@ fill 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31)
    };
    (check) => {
        each_v!(@ check 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31)
    };
    (@ fill $($r:literal)*) => {
        concat!($("    dup v", $r, ".2d, x3\n    add x3, x3, #1\n",)*)
    };
    (@ check $($r:literal)*) => {
        concat!($(
            "    mov x5, v", $r, ".d[0]\n    cmp x5, x3\n    b.ne 9f\n",
            "    mov x5, v", $r, ".d[1]\n    cmp x5, x3\n    b.ne 9f\n",
            "    add x3, x3, #1\n",
        )*)
    };
}

global_asm!(
    ".section .rodata.aspis_user_tests, \"a\"",
    ".balign 16",
    ".global aspis_user_blob",
    "aspis_user_blob:",
    ".ascii \"ASPIS-USER-TESTS\"",
    // The test trap (`super::trap`): the call's number in x8.
    ".macro TRAP num",
    "    mov x8, #\\num",
    "    svc #0x7e57",
    ".endm",
    "",
    // report_end(x0): reports x0, then ends.
    ".global aspis_user_report_end",
    "aspis_user_report_end:",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // spin_report(x0, x1): forever: spins x1 times, then reports x0.
    ".global aspis_user_spin_report",
    "aspis_user_spin_report:",
    "    mov x19, x0",
    "1:  mov x2, x1",
    "2:  subs x2, x2, #1",
    "    b.ne 2b",
    "    mov x0, x19",
    "    TRAP 2",
    "    b 1b",
    "",
    // yield_report(x0): forever: reports x0, then yields.
    ".global aspis_user_yield_report",
    "aspis_user_yield_report:",
    "    mov x19, x0",
    "1:  mov x0, x19",
    "    TRAP 2",
    "    TRAP 1",
    "    b 1b",
    "",
    // sleep_report(x0): sleeps until the deadline x0, reports the result,
    // then ends.
    ".global aspis_user_sleep_report",
    "aspis_user_sleep_report:",
    "    TRAP 3",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // spin(): forever.
    ".global aspis_user_spin",
    "aspis_user_spin:",
    "    b .",
    "",
    // fp(x0, x1, x2): fills v0 to v31 with x0, x0 + 1, ..., then x1 times
    // spins x2 times and checks every register still holds its value;
    // reports 1, or 0xbad at the first that doesn't, then ends.
    ".global aspis_user_fp",
    "aspis_user_fp:",
    "    mov x3, x0",
    each_v!(fill),
    "1:  mov x4, x2",
    "2:  subs x4, x4, #1",
    "    b.ne 2b",
    "    mov x3, x0",
    each_v!(check),
    "    subs x1, x1, #1",
    "    b.ne 1b",
    "    mov x0, #1",
    "    b 8f",
    "9:  mov x0, #0xbad",
    "8:  TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // tpidr(x0, x1): writes x0 to TPIDR_EL0, spins x1 times, reports
    // TPIDR_EL0, then x19 and x30 as the test wrote them, then ends.
    ".global aspis_user_tpidr",
    "aspis_user_tpidr:",
    "    msr tpidr_el0, x0",
    "1:  subs x1, x1, #1",
    "    b.ne 1b",
    "    mrs x0, tpidr_el0",
    "    TRAP 2",
    "    mov x0, x19",
    "    TRAP 2",
    "    mov x0, x30",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // counts(): reports the virtual count and the frequency, which EL0 may
    // read (K19), then reads the physical count, which traps.
    ".global aspis_user_counts",
    "aspis_user_counts:",
    "    mrs x0, cntvct_el0",
    "    TRAP 2",
    "    mrs x0, cntfrq_el0",
    "    TRAP 2",
    "    mrs x0, cntpct_el0",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // brk(): a breakpoint, a debug fault (K70).
    ".global aspis_user_brk",
    "aspis_user_brk:",
    "    brk #1",
    "    b .",
    "",
    // svc_unknown(): a system call the kernel doesn't know, then, if its
    // handler resumes it, reports 0x51 and ends.
    ".global aspis_user_svc_unknown",
    "aspis_user_svc_unknown:",
    "    svc #1",
    "    mov x0, #0x51",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // load(x0): loads from the address x0, reports the value, then ends.
    ".global aspis_user_load",
    "aspis_user_load:",
    "    ldr x0, [x0]",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // store(x0, x1): stores x1 at the address x0, reports x1, then ends
    // (C15: an EL0 store goes through the TLB, as no kernel-side write
    // does).
    ".global aspis_user_store",
    "aspis_user_store:",
    "    str x1, [x0]",
    "    mov x0, x1",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // udf(): an undefined instruction, a user exception with no fault
    // address; if its handler resumes it past the instruction, reports
    // 0xdf and ends.
    ".global aspis_user_udf",
    "aspis_user_udf:",
    "    udf #0",
    "    mov x0, #0xdf",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // serve(x0 endpoint, x1 spins, x2 reply object): forever: receives on
    // x0 with x2; on a call, checks the receive's status in x0 is ok,
    // reports its first word, spins x1 times, then replies with a one-word
    // message, the word plus 1, and receives again. A status other than ok
    // reports 0xbad and spins.
    ".global aspis_user_serve",
    "aspis_user_serve:",
    "    mov x19, x0",
    "    mov x20, x1",
    "    mov x22, x2",
    "    mov x6, x22",
    "    mov x7, #0",
    "    TRAP 5",
    "1:  cbnz x0, 9f",
    "    mov x21, x2",
    "    mov x0, x2",
    "    TRAP 2",
    "    mov x2, x20",
    "2:  subs x2, x2, #1",
    "    b.hi 2b",
    "    mov x0, x19",
    "    mov x1, #8",
    "    add x2, x21, #1",
    "    mov x6, x22",
    "    mov x7, #0",
    "    TRAP 10",
    "    b 1b",
    "9:  mov x0, #0xbad",
    "    TRAP 2",
    "    b .",
    "",
    // call_report(x0 endpoint, x1 deadline, x2 word): calls with a one-word
    // message, reports the call's status, then the reply's first word,
    // then ends.
    ".global aspis_user_call_report",
    "aspis_user_call_report:",
    "    mov x7, x1",
    "    mov x1, #8",
    "    TRAP 4",
    "    mov x19, x2",
    "    TRAP 2",
    "    mov x0, x19",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // call_count(x0 endpoint, x1 calls): calls x1 times with the words 1,
    // 2, ..., each a one-word message, and checks each reply is the word
    // plus 1; reports the calls made, or 0xbad at the first wrong reply,
    // then ends.
    ".global aspis_user_call_count",
    "aspis_user_call_count:",
    "    mov x19, x0",
    "    mov x20, x1",
    "    mov x21, #0",
    "1:  add x21, x21, #1",
    "    mov x0, x19",
    "    mov x1, #8",
    "    mov x2, x21",
    "    mov x7, #0",
    "    TRAP 4",
    "    cbnz x0, 9f",
    "    add x3, x21, #1",
    "    cmp x2, x3",
    "    b.ne 9f",
    "    cmp x21, x20",
    "    b.lo 1b",
    "    mov x0, x21",
    "    b 8f",
    "9:  mov x0, #0xbad",
    "8:  TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // trap_report(x0, x1, x2 arguments, x3 the call's number, x6, x7):
    // makes trap call x3, reports its x0, then ends.
    ".global aspis_user_trap_report",
    "aspis_user_trap_report:",
    "    mov x8, x3",
    "    svc #0x7e57",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // trap_value_report(x0 to x3 arguments, x5 the call's number, x7):
    // makes trap call x5, reports its x0, then its x1 (a count or a mask),
    // then ends. For the eventcount and wait-set calls, which take x0 to
    // x3 and x7 (C14).
    ".global aspis_user_trap_value_report",
    "aspis_user_trap_value_report:",
    "    mov x8, x5",
    "    svc #0x7e57",
    "    mov x19, x1",
    "    TRAP 2",
    "    mov x0, x19",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // trap_all(x0 to x7 arguments, x8 the call's number): makes trap call
    // x8 with every argument register as the test wrote it, reports its x0
    // to x3, then ends (C15's calls, which take up to eight arguments and
    // return up to four results).
    ".global aspis_user_trap_all",
    "aspis_user_trap_all:",
    "    svc #0x7e57",
    "    mov x19, x1",
    "    mov x20, x2",
    "    mov x21, x3",
    "    TRAP 2",
    "    mov x0, x19",
    "    TRAP 2",
    "    mov x0, x20",
    "    TRAP 2",
    "    mov x0, x21",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // revoke_report(x0 address): revokes the capability at x0, reports the
    // result, then ends.
    ".global aspis_user_revoke_report",
    "aspis_user_revoke_report:",
    "    TRAP 7",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // count_report(x0 reports, x1 spins): counts from 1, reports the
    // count, then spins x1 times; forever, or, if x0 isn't 0, until it has
    // made x0 reports, then ends. A report lost or made twice shows as a
    // gap or a repeat.
    ".global aspis_user_count_report",
    "aspis_user_count_report:",
    "    mov x19, #0",
    "    mov x20, x1",
    "    mov x21, x0",
    "1:  add x19, x19, #1",
    "    mov x0, x19",
    "    TRAP 2",
    "    cmp x19, x21",
    "    b.eq 3f",
    "    mov x2, x20",
    "2:  subs x2, x2, #1",
    "    b.hi 2b",
    "    b 1b",
    "3:  TRAP 0",
    "    b .",
    "",
    // load_loop(x0 address, x1 spins): forever: loads from x0, reports the
    // value, then spins x1 times.
    ".global aspis_user_load_loop",
    "aspis_user_load_loop:",
    "    mov x19, x0",
    "    mov x20, x1",
    "1:  ldr x0, [x19]",
    "    TRAP 2",
    "    mov x2, x20",
    "2:  subs x2, x2, #1",
    "    b.hi 2b",
    "    b 1b",
    "",
    // trap_regs_report(x0 to x4 arguments, x5 the call's number, x7):
    // makes trap call x5, reports its x0, x1, x2 and x3, then ends. For
    // the calls that return three values, as MSI_ALLOC and ITS_TEST do
    // (C13b).
    ".global aspis_user_trap_regs_report",
    "aspis_user_trap_regs_report:",
    "    mov x8, x5",
    "    svc #0x7e57",
    "    mov x19, x1",
    "    mov x20, x2",
    "    mov x21, x3",
    "    TRAP 2",
    "    mov x0, x19",
    "    TRAP 2",
    "    mov x0, x20",
    "    TRAP 2",
    "    mov x0, x21",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // pager(x0 endpoint, x1 pager capability, x2 reply object, x3 page,
    // x4 source address): C15's test pager. Forever: receives a page
    // request on x0, reports the header's first word, supplies page x3 of
    // its object from its own page at x4, and reports Supply's status. A
    // receive whose status isn't ok reports 0xbad.
    ".global aspis_user_pager",
    "aspis_user_pager:",
    "    mov x19, x0",
    "    mov x20, x1",
    "    mov x21, x2",
    "    mov x22, x3",
    "    mov x23, x4",
    "1:  mov x0, x19",
    "    mov x6, x21",
    "    mov x7, #0",
    "    TRAP 5",
    "    cbnz x0, 9f",
    "    mov x0, x2",
    "    TRAP 2",
    "    mov x0, x20",
    "    mov x1, x22",
    "    mov x2, #1",
    "    mov x3, x23",
    "    TRAP 43",
    "    TRAP 2",
    "    b 1b",
    "9:  mov x0, #0xbad",
    "    TRAP 2",
    "    b .",
    "",
    // library_calls(x0 entries): calls each entry's function in the
    // kernel interface library, in order, up to the first entry whose
    // function is 0, then ends. An entry is 512 octets
    // (`crate::syscall::testkit::Proc`): the function's address, then its
    // four arguments, AAPCS64's x0 to x3 (the target, the request, the
    // result and the IPC buffer); the program stores the word it returns
    // in the entry's sixth word, and reports it (C17a).
    ".global aspis_user_library_calls",
    "aspis_user_library_calls:",
    "    mov x19, x0",
    "1:  ldp x16, x0, [x19]",
    "    cbz x16, 2f",
    "    ldp x1, x2, [x19, #16]",
    "    ldr x3, [x19, #32]",
    "    blr x16",
    "    str x0, [x19, #40]",
    "    TRAP 2",
    "    add x19, x19, #512",
    "    b 1b",
    "2:  TRAP 0",
    "    b .",
    "",
    // svc_real(): a real call's number, eventcount/read's, from outside
    // the library: an unknown-system-call fault (ADR 0059, rule 4); if its
    // handler resumes it, reports 0x51 and ends (C17a).
    ".global aspis_user_svc_real",
    "aspis_user_svc_real:",
    "    svc #0x0303",
    "    mov x0, #0x51",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // svc_uart(): the test builds' UART read, which only the root server's
    // threads may make: an unknown-system-call fault here; if its handler
    // resumes it, reports 0x51 and ends (C19a).
    ".global aspis_user_svc_uart",
    "aspis_user_svc_uart:",
    "    svc #0x1f01",
    "    mov x0, #0x51",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // C70's programs (kernel specification, "Debugger access to threads
    // and memory"; `crate::debug::tests`).
    //
    // straight(x0): twelve adds to x0, reports it, then ends: a step's
    // program counters are each 4 past the last.
    ".global aspis_user_straight",
    "aspis_user_straight:",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    add x0, x0, #1",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // step_loop(x0 rounds): counts x0 rounds of three instructions in x1,
    // reports the count, then ends: each instruction's place in the run is
    // known, so a step every n instructions has a known program counter.
    ".global aspis_user_step_loop",
    "aspis_user_step_loop:",
    "    mov x1, #0",
    "1:  add x1, x1, #1",
    "    subs x0, x0, #1",
    "    b.ne 1b",
    "    mov x0, x1",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // bytes_up(x0 address, x1 value): stores x1's low octet at x0 + 0, 1,
    // ..., 7 in turn, then ends. bytes_down: at x0 + 7, 6, ..., 0. A
    // watchpoint's first fault in each order names its lowest and its
    // highest octet.
    ".global aspis_user_bytes_up",
    "aspis_user_bytes_up:",
    "    strb w1, [x0]",
    "    strb w1, [x0, #1]",
    "    strb w1, [x0, #2]",
    "    strb w1, [x0, #3]",
    "    strb w1, [x0, #4]",
    "    strb w1, [x0, #5]",
    "    strb w1, [x0, #6]",
    "    strb w1, [x0, #7]",
    "    TRAP 0",
    "    b .",
    ".global aspis_user_bytes_down",
    "aspis_user_bytes_down:",
    "    strb w1, [x0, #7]",
    "    strb w1, [x0, #6]",
    "    strb w1, [x0, #5]",
    "    strb w1, [x0, #4]",
    "    strb w1, [x0, #3]",
    "    strb w1, [x0, #2]",
    "    strb w1, [x0, #1]",
    "    strb w1, [x0]",
    "    TRAP 0",
    "    b .",
    "",
    // words(x0 address, x1 value): loads the four doublewords from x0, then
    // stores x1 into each, then ends.
    ".global aspis_user_words",
    "aspis_user_words:",
    "    ldr x2, [x0]",
    "    ldr x2, [x0, #8]",
    "    ldr x2, [x0, #16]",
    "    ldr x2, [x0, #24]",
    "    str x1, [x0]",
    "    str x1, [x0, #8]",
    "    str x1, [x0, #16]",
    "    str x1, [x0, #24]",
    "    TRAP 0",
    "    b .",
    "",
    // mdccsr(): reads MDCCSR_EL0, which MDSCR_EL1.TDCC traps (K70); if its
    // handler resumes it past the read, reports 0xdcc and ends.
    ".global aspis_user_mdccsr",
    "aspis_user_mdccsr:",
    "    mrs x0, mdccsr_el0",
    "    mov x0, #0xdcc",
    "    TRAP 2",
    "    TRAP 0",
    "    b .",
    "",
    // brk0(): `brk #0`, a breakpoint; brk_exit(): `brk #0xe00`, the
    // runtime's exit (K81), also a breakpoint to the kernel.
    ".global aspis_user_brk0",
    "aspis_user_brk0:",
    "    brk #0",
    "    b .",
    ".global aspis_user_brk_exit",
    "aspis_user_brk_exit:",
    "    brk #0xe00",
    "    b .",
    "",
    ".global aspis_user_blob_end",
    "aspis_user_blob_end:",
);

unsafe extern "C" {
    static aspis_user_blob: u8;
    static aspis_user_blob_end: u8;
    static aspis_user_report_end: u8;
    static aspis_user_spin_report: u8;
    static aspis_user_yield_report: u8;
    static aspis_user_sleep_report: u8;
    static aspis_user_spin: u8;
    static aspis_user_fp: u8;
    static aspis_user_tpidr: u8;
    static aspis_user_counts: u8;
    static aspis_user_brk: u8;
    static aspis_user_svc_unknown: u8;
    static aspis_user_load: u8;
    static aspis_user_store: u8;
    static aspis_user_udf: u8;
    static aspis_user_serve: u8;
    static aspis_user_call_report: u8;
    static aspis_user_call_count: u8;
    static aspis_user_trap_report: u8;
    static aspis_user_trap_value_report: u8;
    static aspis_user_trap_all: u8;
    static aspis_user_revoke_report: u8;
    static aspis_user_count_report: u8;
    static aspis_user_load_loop: u8;
    static aspis_user_trap_regs_report: u8;
    static aspis_user_pager: u8;
    static aspis_user_library_calls: u8;
    static aspis_user_svc_real: u8;
    static aspis_user_svc_uart: u8;
    static aspis_user_straight: u8;
    static aspis_user_step_loop: u8;
    static aspis_user_bytes_up: u8;
    static aspis_user_bytes_down: u8;
    static aspis_user_words: u8;
    static aspis_user_mdccsr: u8;
    static aspis_user_brk0: u8;
    static aspis_user_brk_exit: u8;
}

/// An EL0 test program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    /// Reports x0, then ends.
    ReportEnd,
    /// Forever spins x1 times, then reports x0.
    SpinReport,
    /// Forever reports x0, then yields.
    YieldReport,
    /// Sleeps until the deadline x0, reports the result, ends.
    SleepReport,
    /// Spins forever.
    Spin,
    /// Checks its FP and SIMD registers across preemptions (x0 pattern, x1
    /// rounds, x2 spins per round); reports 1, or 0xbad.
    Fp,
    /// Writes TPIDR_EL0 (x0), spins (x1), reports it, then x19 and x30.
    Tpidr,
    /// Reports the virtual count and frequency, then reads the physical
    /// count, which traps.
    Counts,
    /// A breakpoint.
    Brk,
    /// An unknown system call, then reports 0x51 and ends.
    SvcUnknown,
    /// Loads from x0, reports the value, ends.
    Load,
    /// Stores x1 at x0, reports x1, ends.
    Store,
    /// An undefined instruction; resumed past it, reports 0xdf and ends.
    Udf,
    /// A server's loop on the endpoint at x0 with the reply object at x2,
    /// spinning x1 times on each call; reports each caller's first word,
    /// and replies with it plus 1. A receive whose status isn't ok reports
    /// 0xbad.
    Serve,
    /// Calls the endpoint at x0, with deadline x1 and word x2; reports the
    /// status, then the reply's first word, then ends.
    CallReport,
    /// Calls the endpoint at x0 x1 times, checking each reply; reports the
    /// calls made, or 0xbad, then ends.
    CallCount,
    /// Makes trap call x3 with x0 to x2, x6 and x7 as the test wrote them;
    /// reports its x0, then ends.
    TrapReport,
    /// Makes trap call x5 with x0 to x3 and x7 as the test wrote them;
    /// reports its x0, then its x1, then ends.
    TrapValueReport,
    /// Makes trap call x8 (the spec's `call`) with x0 to x7 as the test
    /// wrote them; reports its x0 to x3, then ends (C15).
    TrapAll,
    /// Revokes the capability at x0, reports the result, ends.
    RevokeReport,
    /// Counts from 1, reports the count, and spins x1 times: forever, or,
    /// if x0 isn't 0, x0 times, then ends.
    CountReport,
    /// Forever loads from x0, reports the value, and spins x1 times.
    LoadLoop,
    /// Makes trap call x5 with x0 to x4 and x7 as the test wrote them;
    /// reports its x0, x1, x2 and x3, then ends.
    TrapRegsReport,
    /// C15's test pager: forever receives a page request on the endpoint
    /// at x0 with the reply object at x2, reports the request's first
    /// header word, supplies page x3 of the object whose pager capability
    /// is at x1 from its own page at x4, and reports Supply's status.
    Pager,
    /// Calls the kernel interface library's functions the entries at x0
    /// name, up to one that names none, storing and reporting each return
    /// word, then ends (C17a; `crate::syscall::testkit`).
    LibraryCalls,
    /// `svc #0x0303`, a real call's number, from outside the library: an
    /// unknown-system-call fault; resumed, reports 0x51 and ends (C17a).
    SvcReal,
    /// `svc #0x1f01`, the UART read, which is the root server's alone: an
    /// unknown-system-call fault; resumed, reports 0x51 and ends (C19a).
    SvcUart,
    /// Twelve adds to x0, reports it, ends (C70).
    Straight,
    /// x0 rounds of three instructions, counted in x1; reports the count,
    /// ends (C70).
    StepLoop,
    /// Stores x1's low octet at x0 + 0 to 7, in turn, then ends (C70).
    BytesUp,
    /// The same, at x0 + 7 down to 0 (C70).
    BytesDown,
    /// Loads the four doublewords at x0, then stores x1 into each, then
    /// ends (C70).
    Words,
    /// Reads MDCCSR_EL0, which traps; resumed past it, reports 0xdcc and
    /// ends (C70).
    Mdccsr,
    /// `brk #0` (C70).
    Brk0,
    /// `brk #0xe00`, the runtime's exit (C70).
    BrkExit,
}

/// The blob, the marker included.
pub fn blob() -> &'static [u8] {
    let start = &raw const aspis_user_blob;
    let end = &raw const aspis_user_blob_end;
    // SAFETY: the linker placed the blob, contiguous, between the two
    // symbols, in read-only data.
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}

impl Program {
    /// The program's offset in the blob.
    pub fn offset(self) -> u64 {
        let p = match self {
            Program::ReportEnd => &raw const aspis_user_report_end,
            Program::SpinReport => &raw const aspis_user_spin_report,
            Program::YieldReport => &raw const aspis_user_yield_report,
            Program::SleepReport => &raw const aspis_user_sleep_report,
            Program::Spin => &raw const aspis_user_spin,
            Program::Fp => &raw const aspis_user_fp,
            Program::Tpidr => &raw const aspis_user_tpidr,
            Program::Counts => &raw const aspis_user_counts,
            Program::Brk => &raw const aspis_user_brk,
            Program::SvcUnknown => &raw const aspis_user_svc_unknown,
            Program::Load => &raw const aspis_user_load,
            Program::Store => &raw const aspis_user_store,
            Program::Udf => &raw const aspis_user_udf,
            Program::Serve => &raw const aspis_user_serve,
            Program::CallReport => &raw const aspis_user_call_report,
            Program::CallCount => &raw const aspis_user_call_count,
            Program::TrapReport => &raw const aspis_user_trap_report,
            Program::TrapValueReport => &raw const aspis_user_trap_value_report,
            Program::TrapAll => &raw const aspis_user_trap_all,
            Program::RevokeReport => &raw const aspis_user_revoke_report,
            Program::CountReport => &raw const aspis_user_count_report,
            Program::LoadLoop => &raw const aspis_user_load_loop,
            Program::TrapRegsReport => &raw const aspis_user_trap_regs_report,
            Program::Pager => &raw const aspis_user_pager,
            Program::LibraryCalls => &raw const aspis_user_library_calls,
            Program::SvcReal => &raw const aspis_user_svc_real,
            Program::SvcUart => &raw const aspis_user_svc_uart,
            Program::Straight => &raw const aspis_user_straight,
            Program::StepLoop => &raw const aspis_user_step_loop,
            Program::BytesUp => &raw const aspis_user_bytes_up,
            Program::BytesDown => &raw const aspis_user_bytes_down,
            Program::Words => &raw const aspis_user_words,
            Program::Mdccsr => &raw const aspis_user_mdccsr,
            Program::Brk0 => &raw const aspis_user_brk0,
            Program::BrkExit => &raw const aspis_user_brk_exit,
        };
        p as u64 - (&raw const aspis_user_blob) as u64
    }
}
