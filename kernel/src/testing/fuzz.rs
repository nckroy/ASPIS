// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fuzz mode: what a test kernel does in place of its tests when its
//! command line has `test.fuzz` (C71; ADR 0068, rule 11;
//! docs/design/call-language.md, "The kernel-call fuzzer").
//!
//! The initial image then carries the fuzzer's programs: `fuzz-root` as
//! the root server, and `fuzz-worker`. The first thread is the fuzzer's
//! *supervisor*. [`run`] gives it [`SUPERVISOR_BUDGET_US`] in every
//! [`PERIOD_US`] of the boot core and starts it. The boot core then runs
//! the scheduler like any other, and comes back once a second to print a
//! heartbeat and to check for progress.
//!
//! **The oracle's part that is here.**
//!
//! - A call that returns a status it doesn't declare panics at once, where
//!   the in-QEMU tests only note it (`super::status`).
//! - Each executor turns its *audit flag* on for the calls it wants
//!   audited. When a flagged call ends, and when it blocks, the exit path
//!   audits every live object ([`leaving`]), once it has chosen what runs
//!   next: its own core's, if a thread runs there next, or else the next
//!   core's to return to EL0, under the same kernel lock. So the audit also
//!   sees the state just after a thread blocked, which is where a bug in
//!   donation or a wait queue shows. A call made again after a preemption
//!   point hasn't ended, and isn't audited.
//! - If no program ends for [`STALLED_S`] seconds, the kernel panics. The
//!   sandbox (`aspis_kfuzz::sandbox`) leaves no legal reason for that.
//!
//! **The test trap is closed** to every thread but the supervisor: a
//! victim's random `svc` must not end the run or take the root job's
//! memory. From another thread the trap is an unknown system call, as in a
//! production kernel. The one exception is an executor's own audit flag
//! ([`open_to`]). No trap number is added: the supervisor and the
//! executors speak through REPORT, whose words `aspis_kfuzz::reports`
//! lists.
//!
//! **Every report names the program.** Whatever panics, the panic path
//! prints the seed, the program's index and the audit spacing
//! ([`where_line`]), and then each core's last calls (`super::ring`).

use super::{audit, ring, status, trap};
use crate::cap::{self, boot as cboot};
use crate::log::Line;
use crate::mm::BootCell;
use crate::sched::object::{Tcb, flag};
use crate::sched::percore::this_core;
use crate::sched::{context, thread};
use crate::{timer, uart};
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use kcap::cap::Cap;

/// The words of REPORT (module docs). The fuzzer's crate has them too, so
/// the two can't differ, and the kernel needn't depend on it.
#[path = "../../../crates/kfuzz/src/reports.rs"]
#[allow(dead_code)]
pub mod reports;

/// Marks a kernel with fuzz mode; CI checks that production images never
/// contain it (ADR 0036, rule 8).
#[used]
#[unsafe(link_section = ".aspis_test_marker")]
static FUZZ_MARKER: [u8; 16] = *b"ASPIS-FUZZ-MODE!";

/// The supervisor's budget on the boot core in every [`PERIOD_US`]. The
/// rest is for the main threads of the processes it spawns, which start
/// there.
const SUPERVISOR_BUDGET_US: u64 = 6_000;
const PERIOD_US: u64 = 10_000;
/// How long may pass with no program ending, in seconds.
const STALLED_S: u64 = 30;
/// The most executors in a program.
const EXECUTORS: usize = 3;

/// Whether this boot fuzzes.
static ON: AtomicBool = AtomicBool::new(false);
/// Whether the command line asked for fuzz mode ([`note`]), and the
/// kernel's virtual address.
static ASKED: AtomicBool = AtomicBool::new(false);
static BASE: AtomicU64 = AtomicU64::new(0);
/// The first thread.
static SUPERVISOR: AtomicU64 = AtomicU64::new(0);
/// This program's executors, or 0, and their audit flags.
static THREADS: [AtomicU64; EXECUTORS] = [const { AtomicU64::new(0) }; EXECUTORS];
static FLAGS: [AtomicBool; EXECUTORS] = [const { AtomicBool::new(false) }; EXECUTORS];
/// A flagged call stopped, so the next pass through the kernel that
/// returns to EL0, on any core, ends with an audit.
static DUE: AtomicBool = AtomicBool::new(false);

/// What the supervisor said of the run and of the program that runs now.
static SEED: AtomicU64 = AtomicU64::new(0);
static SPACING: AtomicU64 = AtomicU64::new(0);
static INDEX: AtomicU64 = AtomicU64::new(0);
/// How many programs ended, and the count when the last one did.
static ENDED: AtomicU64 = AtomicU64::new(0);
static ENDED_AT: AtomicU64 = AtomicU64::new(0);
/// How many calls the executors made, and how many audits followed one.
static CALLS: AtomicU64 = AtomicU64::new(0);
static AUDITED: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicBool = AtomicBool::new(false);

/// The text the supervisor has sent so far.
static TEXT: BootCell<Line> = BootCell::new(Line::new());

/// Whether this boot fuzzes.
pub fn on() -> bool {
    ON.load(Relaxed)
}

/// `t`'s number among this program's executors.
fn executor(t: Tcb) -> Option<usize> {
    THREADS.iter().position(|e| e.load(Relaxed) == t.0)
}

/// Whether `t` is an executor of this program.
pub fn is_executor(t: Tcb) -> bool {
    executor(t).is_some()
}

/// Runs `f` with `t` this program's one executor, for a test of the planted
/// bugs.
pub fn with_executor(t: Tcb, f: impl FnOnce()) {
    THREADS[0].store(t.0, Relaxed);
    f();
    THREADS[0].store(0, Relaxed);
}

/// Takes `t`'s `svc` with immediate `imm`, before the dispatch: the test
/// trap's call, if it is one `t` may make, or a call a planted bug makes
/// itself (`super::plant`). Returns whether it took the call.
pub fn takes(t: Tcb, imm: u64, cx: &crate::syscall::Cx) -> bool {
    if imm == trap::IMM && open_to(t) {
        trap::handle(t, cx);
        return true;
    }
    on() && super::plant::before(t, imm as u16)
}

/// Whether `t` may use the test trap for the call in its registers (module
/// docs).
pub fn open_to(t: Tcb) -> bool {
    if !on() || SUPERVISOR.load(Relaxed) == t.0 {
        return true;
    }
    let (number, word) = t.with(|b| (b.ctx.x[8], b.ctx.x[0]));
    executor(t).is_some()
        && number == trap::REPORT
        && matches!(word, reports::AUDIT_ON | reports::AUDIT_OFF)
}

/// Takes `t`'s REPORT, which [`open_to`] let through: the word and its
/// argument.
pub fn report(t: Tcb, word: u64, x1: u64) {
    match word {
        reports::AUDIT_ON | reports::AUDIT_OFF => {
            if let Some(i) = executor(t) {
                FLAGS[i].store(word == reports::AUDIT_ON, Relaxed);
            }
        }
        reports::SEED => SEED.store(x1, Relaxed),
        reports::SPACING => SPACING.store(x1, Relaxed),
        reports::BEGIN => INDEX.store(x1, Relaxed),
        reports::EXECUTOR => register(t, x1),
        reports::FORCE_PREEMPT => trap::FORCE_PREEMPT.store(x1 != 0, Relaxed),
        reports::EXECUTORS_DONE => {
            trap::FORCE_PREEMPT.store(false, Relaxed);
            for (e, f) in THREADS.iter().zip(&FLAGS) {
                e.store(0, Relaxed);
                f.store(false, Relaxed);
            }
        }
        reports::AUDIT if x1 == 0 => audit::audit(),
        reports::AUDIT => audit::full(),
        reports::END => {
            ENDED.fetch_add(1, Relaxed);
            ENDED_AT.store(timer::now(), Relaxed);
        }
        reports::TEXT => {
            let octets = x1.to_le_bytes();
            for c in octets.into_iter().filter(|c| *c != 0) {
                // One octet a character: a message is ASCII, and an octet
                // that isn't must not panic in the middle of a report.
                let c = if c.is_ascii() { c as char } else { '?' };
                // SAFETY: under the kernel lock, for this write only.
                let _ = unsafe { TEXT.get_mut() }.write_char(c);
            }
        }
        reports::PRINT => {
            let mut line = take_text();
            let _ = line.write_char('\n');
            uart::write(line.as_str());
        }
        reports::FINDING => panic!("fuzz finding: {}", take_text().as_str()),
        reports::BROKEN => panic!("the fuzzer itself failed: {}", take_text().as_str()),
        reports::DONE => DONE.store(true, Relaxed),
        _ => panic!("the fuzzer itself failed: it reported {word:#x}"),
    }
}

/// The text sent since the last call, which starts again.
fn take_text() -> Line {
    // SAFETY: under the kernel lock, and the reference ends here.
    core::mem::replace(unsafe { TEXT.get_mut() }, Line::new())
}

/// Registers the thread whose capability `t` names at `address`.
fn register(t: Tcb, address: u64) {
    let thread = match crate::ipc::syscall::lookup(t, address) {
        Ok((_, Cap::Thread { ptr, .. })) => ptr,
        other => panic!("the fuzzer itself failed: no executor at {address:#x}: {other:x?}"),
    };
    match THREADS.iter().find(|e| e.load(Relaxed) == 0) {
        Some(e) => e.store(thread, Relaxed),
        None => panic!("the fuzzer itself failed: more than {EXECUTORS} executors"),
    }
}

/// `t`'s call has ended, or waits (`super::status`). With `first`, this is
/// its dispatch; without, the end of a wait.
pub fn stopped(t: Tcb, first: bool) {
    if !on() {
        return;
    }
    let Some(i) = executor(t) else {
        return;
    };
    if first {
        CALLS.fetch_add(1, Relaxed);
    }
    if FLAGS[i].load(Relaxed) {
        DUE.store(true, Relaxed);
    }
}

/// The last thing a core does before it returns to EL0: the audit, if a
/// flagged call has stopped since the last (module docs).
pub fn leaving() {
    if on() && DUE.swap(false, Relaxed) {
        audit::audit();
        AUDITED.fetch_add(1, Relaxed);
    }
}

/// Whether the audits at forced preemption points are for `t`'s calls too:
/// in fuzz mode, only for an executor whose flag is on.
pub fn audits_points(t: Tcb) -> bool {
    !on() || executor(t).is_some_and(|i| FLAGS[i].load(Relaxed))
}

/// A panic report's line that names the program (module docs).
pub fn where_line() -> Option<Line> {
    if !on() {
        return None;
    }
    let mut line = Line::new();
    let _ = write!(
        line,
        "fuzz: seed {:#x}, program {}, audit every {}, after {} programs and {} calls, at call {}",
        SEED.load(Relaxed),
        INDEX.load(Relaxed),
        SPACING.load(Relaxed),
        ENDED.load(Relaxed),
        CALLS.load(Relaxed),
        ring::last(),
    );
    Some(line)
}

/// Prints one line.
fn say(args: core::fmt::Arguments<'_>) {
    let mut line = Line::new();
    let _ = line.write_fmt(args);
    let _ = line.write_char('\n');
    uart::write(line.as_str());
}

/// Whether the boot core has something to look at before its next
/// heartbeat: the run is over, or the supervisor stopped.
fn over() -> bool {
    DONE.load(Relaxed) || !Tcb(SUPERVISOR.load(Relaxed)).has(flag::RESUMED)
}

/// Notes whether the command line `line` has `test.fuzz`, and returns it:
/// then the boot runs no test, and [`run`] fuzzes once every core is up
/// (`super::run`). `base` is the kernel's virtual address, for a host that
/// has only a core's program counter to go by. `test.fuzz-plant=<name>`
/// arms a planted bug (`super::plant`).
pub fn note(base: u64, line: &[u8]) -> bool {
    if kargs::lookup(line, "test.fuzz").count == 0 {
        return false;
    }
    ASKED.store(true, Relaxed);
    BASE.store(base, Relaxed);
    if let Some(Some(v)) = kargs::lookup(line, "test.fuzz-plant").value {
        match super::plant::arm(v.raw()) {
            Some(name) => say(format_args!("fuzz: plant {name} is armed")),
            None => panic!("the fuzzer itself failed: no plant is named {}", v.raw()),
        }
    }
    true
}

/// Whether [`note`] found `test.fuzz`.
pub fn noted() -> bool {
    ASKED.load(Relaxed)
}

/// Fuzzes until the supervisor says it is done, then ends QEMU with status
/// 0 (module docs). Every core is up.
pub fn run() -> ! {
    let base = BASE.load(Relaxed);
    // SAFETY: the boot core is its only writer, under the kernel lock; the
    // panic path only reads it.
    unsafe { super::CURRENT = Some("kernel_calls") };
    let t = Tcb(crate::sched::boot::first_thread());
    SUPERVISOR.store(t.0, Relaxed);
    ON.store(true, Relaxed);
    // The host reads the program's index itself from a kernel that has
    // gone silent.
    say(format_args!(
        "fuzz: the kernel is at {base:#x}, the program's index at {:#x}",
        core::ptr::addr_of!(INDEX) as u64
    ));
    // What the boot left, before anything else has run.
    audit::full();

    // The boot gave the thread its spaces, buffer, registers and context
    // (`crate::root`), and no test has changed them.
    let ctx = cboot::root_slot(cboot::FIRST_CONTEXT);
    assert!(
        matches!(cap::cap(ctx), Cap::SchedContext { ptr, .. } if t.state().sc == ptr),
        "the first thread's context isn't bound to it"
    );
    let control = crate::sched::boot::control_slot(this_core().index);
    context::configure(control, ctx, SUPERVISOR_BUDGET_US, PERIOD_US, 0, 0)
        .unwrap_or_else(|e| panic!("can't configure the supervisor's context: {e:?}"));
    let (start, second) = (timer::now(), timer::frequency());
    ENDED_AT.store(start, Relaxed);
    thread::resume(cboot::root_slot(cboot::FIRST_THREAD))
        .unwrap_or_else(|e| panic!("can't resume the supervisor: {e:?}"));

    while !super::driver::run_until(over, second) {
        heartbeat(start);
        let idle = timer::now().saturating_sub(ENDED_AT.load(Relaxed)) / second;
        assert!(
            idle < STALLED_S,
            "fuzz finding: stalled: no program ended for {idle} s"
        );
    }
    if !DONE.load(Relaxed) {
        let f = t.state().fault;
        panic!(
            "the fuzzer itself failed: the supervisor stopped: fault kind {}, ESR {:#x}, PC {:#x}, address {:#x}",
            f.kind, f.esr, f.pc, f.addr
        );
    }
    audit::full();
    heartbeat(start);
    status::final_check();
    assert!(
        ENDED.load(Relaxed) != 0 && CALLS.load(Relaxed) != 0,
        "the fuzzer itself failed: it made no calls"
    );
    say(format_args!("fuzz: done"));
    super::exit(0)
}

/// The line a second that shows the kernel is alive.
fn heartbeat(start: u64) {
    let (audits, us) = audit::cost();
    say(format_args!(
        "fuzz: {} s, {} programs, {} calls, {} of them audited, {audits} audits, {us} us each",
        timer::now().saturating_sub(start) / timer::frequency(),
        ENDED.load(Relaxed),
        CALLS.load(Relaxed),
        AUDITED.load(Relaxed),
    ));
}
