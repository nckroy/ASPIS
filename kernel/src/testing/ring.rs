// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The recent system calls of each core, for the panic report (test builds
//! only; C71): what was asked of the kernel just before it panicked.
//!
//! - **What is kept.** The last [`CALLS`] calls each core dispatched: the
//!   thread, the call's number, x0 to x7 as they arrived, and the status
//!   once the call has ended. Every call has a sequence number, one count
//!   for all cores, taken under the kernel lock, so the numbers are the
//!   order the calls were dispatched in. The test trap's aliases of real
//!   calls are kept too, its three adapted ones with the trap's registers
//!   (`super::trap`); the calls only tests make are not.
//! - **When.** The status check ([`super::status`]) sees every call begin
//!   and end, and tells this module: [`dispatched`], then [`ended`] with
//!   the call's status, or [`forgotten`] when x0 will hold none, as after a
//!   fault or when the call destroyed its own thread. A call that ends in
//!   its dispatch is noted there, before its postconditions are checked
//!   ([`super::post`]), even if its thread then loses the core. One that
//!   had to wait is noted as its thread returns to EL0. So a call shown as
//!   not returned was running when the kernel panicked, or waits, or its
//!   wait is over and its thread hasn't run since.
//! - **A call made again** from its `svc`, after a preemption point
//!   stopped it (`crate::sched::entry::restart`), stays one entry, which
//!   counts how many times it was dispatched again, and the last one's
//!   number. Otherwise one long call would push out everything before it.
//! - **In the report.** In a test build the panic handler prints the rings
//!   on the UART, after the other cores have stopped, oldest call first
//!   ([`lines`]). The last line but one is the last call any core began.
//!
//! An entry is named from its thread (`SchedState::ring`), so a call that
//! blocked on one core and ended on another finds its entry. Everything is
//! written under the kernel lock. The words are atomics because the panic
//! path reads them without it.

use crate::log::Line;
use crate::sched::object::Tcb;
use crate::sched::percore::this_core;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use kinterface::status::DELIVERED;
use kirq::MAX_CORES;

/// How many calls each core keeps.
pub const CALLS: usize = 64;

/// How a call stands, in [`Entry::state`].
const RUNNING: u64 = 0;
const ENDED: u64 = 1;
const NO_STATUS: u64 = 2;

/// One call.
struct Entry {
    /// Its sequence number, from 1; 0 for an entry never used.
    seq: AtomicU64,
    thread: AtomicU64,
    number: AtomicU64,
    x: [AtomicU64; 8],
    /// How many times it was made again, and the last one's number.
    again: AtomicU64,
    last: AtomicU64,
    state: AtomicU64,
    /// x0 as the call ended, with [`ENDED`].
    status: AtomicU64,
}

/// A core's calls: entry `n % CALLS` holds its `n`th, from 0.
struct Ring {
    made: AtomicU64,
    entries: [Entry; CALLS],
}

static RINGS: [Ring; MAX_CORES] = [const {
    Ring {
        made: AtomicU64::new(0),
        entries: [const {
            Entry {
                seq: AtomicU64::new(0),
                thread: AtomicU64::new(0),
                number: AtomicU64::new(0),
                x: [const { AtomicU64::new(0) }; 8],
                again: AtomicU64::new(0),
                last: AtomicU64::new(0),
                state: AtomicU64::new(RUNNING),
                status: AtomicU64::new(0),
            }
        }; CALLS],
    }
}; MAX_CORES];

/// The last sequence number taken.
static SEQ: AtomicU64 = AtomicU64::new(0);

/// An entry's name, kept in its thread: its sequence number in bits 16 to
/// 63, its core in bits 8 to 15 and its place in the ring in bits 0 to 7.
/// 0 names none.
const fn name_of(seq: u64, core: usize, at: usize) -> u64 {
    seq << 16 | (core as u64) << 8 | at as u64
}
const _: () = assert!(CALLS <= 1 << 8 && MAX_CORES <= 1 << 8);

/// The entry of `t`'s call, if it has one not yet known to have ended, and
/// that newer calls haven't overwritten.
fn running(t: Tcb) -> Option<&'static Entry> {
    let name = t.state().ring;
    if name == 0 {
        return None;
    }
    let e = RINGS
        .get((name >> 8 & 0xff) as usize)?
        .entries
        .get((name & 0xff) as usize)?;
    (e.seq.load(Relaxed) == name >> 16 && e.state.load(Relaxed) == RUNNING).then_some(e)
}

/// `t` begins call `n`, or, with `again`, makes the one it began again
/// from its `svc` (module docs).
pub fn dispatched(t: Tcb, n: u16, again: bool) {
    let seq = SEQ.fetch_add(1, Relaxed) + 1;
    if again && let Some(e) = running(t) {
        e.again.fetch_add(1, Relaxed);
        e.last.store(seq, Relaxed);
        return;
    }
    let core = this_core().index;
    let ring = &RINGS[core];
    let at = ring.made.fetch_add(1, Relaxed) as usize % CALLS;
    let e = &ring.entries[at];
    e.seq.store(seq, Relaxed);
    e.thread.store(t.0, Relaxed);
    e.number.store(u64::from(n), Relaxed);
    let x = t.with(|b| {
        b.s.ring = name_of(seq, core, at);
        b.ctx.x
    });
    for (to, from) in e.x.iter().zip(x) {
        to.store(from, Relaxed);
    }
    e.again.store(0, Relaxed);
    e.last.store(seq, Relaxed);
    e.state.store(RUNNING, Relaxed);
    e.status.store(0, Relaxed);
}

/// `t`'s call ended, with `x0` its status.
pub fn ended(t: Tcb, x0: u64) {
    if let Some(e) = running(t) {
        e.status.store(x0, Relaxed);
        e.state.store(ENDED, Relaxed);
    }
}

/// `t`'s x0 will hold no status of its call.
pub fn forgotten(t: Tcb) {
    if let Some(e) = running(t) {
        e.state.store(NO_STATUS, Relaxed);
    }
}

/// The number of the last call any core began.
pub fn last() -> u64 {
    SEQ.load(Relaxed)
}

/// Calls `f` with each entry still kept, in the order the calls began, and
/// its core.
fn each(mut f: impl FnMut(usize, &Entry)) {
    // Each core's next entry, as its count of calls. A ring's entries are
    // in order, so the oldest of the cores' next ones comes next.
    let mut next = [0u64; MAX_CORES];
    for (n, r) in next.iter_mut().zip(&RINGS) {
        *n = r.made.load(Relaxed).saturating_sub(CALLS as u64);
    }
    loop {
        let mut oldest: Option<(u64, usize)> = None;
        for (core, (&n, r)) in next.iter().zip(&RINGS).enumerate() {
            if n < r.made.load(Relaxed) {
                let seq = r.entries[n as usize % CALLS].seq.load(Relaxed);
                if oldest.is_none_or(|(s, _)| seq < s) {
                    oldest = Some((seq, core));
                }
            }
        }
        let Some((_, core)) = oldest else {
            return;
        };
        f(core, &RINGS[core].entries[next[core] as usize % CALLS]);
        next[core] += 1;
    }
}

/// The first line of the report's calls, and the last (module docs).
pub const FIRST_LINE: &str =
    "recent system calls, oldest first: number, core, thread, call(x0 to x7) = status";
pub const LAST_LINE: &str = "end of the recent system calls";

/// Calls `f` with each line of the report: in fuzz mode the line that
/// names the fuzzer's program (`super::fuzz::where_line`), then
/// [`FIRST_LINE`], a line a call, then [`LAST_LINE`]. It takes no lock:
/// the panic path calls it once the other cores have stopped, or had their
/// time to.
pub fn lines(mut f: impl FnMut(&str)) {
    // In fuzz mode, which of the fuzzer's programs ran (C71).
    if let Some(l) = super::fuzz::where_line() {
        f(l.as_str());
    }
    f(FIRST_LINE);
    each(|core, e| f(describe(core, e).as_str()));
    f(LAST_LINE);
}

/// One call's line.
fn describe(core: usize, e: &Entry) -> Line {
    let mut l = Line::new();
    let n = e.number.load(Relaxed) as u16;
    let _ = write!(
        l,
        "  {} core {core} thread {:#x} {n:#06x} {}(",
        e.seq.load(Relaxed),
        e.thread.load(Relaxed),
        Name(n),
    );
    for (i, x) in e.x.iter().enumerate() {
        let comma = if i == 0 { "" } else { ", " };
        let _ = write!(l, "{comma}{:#x}", x.load(Relaxed));
    }
    let _ = match e.state.load(Relaxed) {
        RUNNING => write!(l, ") hasn't returned"),
        ENDED => {
            let x0 = e.status.load(Relaxed);
            let status = kipc::msg::Status::ALL
                .iter()
                .find(|s| **s as u64 == x0 & !DELIVERED)
                .map_or("not a status", |s| s.name());
            write!(l, ") = {x0:#x} {status}")
        }
        _ => write!(l, ") ended without a status"),
    };
    let again = e.again.load(Relaxed);
    if again != 0 {
        let _ = write!(
            l,
            ", made again {again} times, last as {}",
            e.last.load(Relaxed)
        );
    }
    l
}

/// A call's name: `interface/method`, for the first method that makes it.
struct Name(u16);

impl core::fmt::Display for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let row = kabi::METHODS
            .iter()
            .find(|m| m.implementation == kabi::Impl::Call(self.0));
        let Some(m) = row else {
            return f.write_str("unknown");
        };
        let interface = kabi::iface::ALL
            .iter()
            .find(|i| i.0 == m.interface)
            .map_or("?", |i| i.1);
        write!(f, "{interface}/{}", m.name)
    }
}

/// `test.panic`'s calls, before it panics: a wait that blocks for good,
/// then a read of no capability, with a number of its own in each
/// register. `cargo xtask test` looks for both, and for the read last, in
/// the forced panic's report. The threads stay as they are: the kernel is
/// about to panic.
pub fn before_forced_panic() {
    let mut sc = tests::scratch();
    let s = crate::sched::testkit::space(&mut sc);
    let (ec, _) = crate::ipc::testkit::ec_obj(&mut sc);
    let wait = tests::call(
        super::trap::EC_WAIT,
        [sc.addr_of(ec), 0xc71, 0, 0, 0, 0, 0, 0],
    );
    tests::until_blocked(crate::sched::testkit::spawn_in(&mut sc, s, wait).tcb);
    let read = tests::call(super::trap::EC_READ, FORCED_READ);
    tests::until_ended(crate::sched::testkit::spawn_in(&mut sc, s, read).tcb);
}

/// The forced panic's last call's registers: x0 resolves to no capability.
const FORCED_READ: [u64; 8] = [
    0xc71_0000_0000_0000,
    0xc711,
    0xc712,
    0xc713,
    0xc714,
    0xc715,
    0xc716,
    0xc717,
];

mod tests {
    use super::*;
    use crate::cap;
    use crate::cap::testkit::Scratch;
    use crate::ipc::testkit::{ec_obj, endpoint_obj, idle_thread, slots_of};
    use crate::sched::object::{Wait, flag};
    use crate::sched::testkit::{self, Spec, User, ms, space, spawn_in};
    use crate::sched::thread;
    use crate::testing::driver::run_until;
    use crate::testing::trap::{DELETE, EC_ADVANCE, EC_READ, EC_WAIT, FORCE_PREEMPT};
    use crate::testing::user::Program;
    use kmem::untyped::ObjectType;

    /// The thread [`blocked`] and [`done`] watch.
    static WATCHED: AtomicU64 = AtomicU64::new(0);

    fn watched() -> Tcb {
        Tcb(WATCHED.load(Relaxed))
    }

    fn blocked() -> bool {
        watched().wait() != Wait::None
    }

    fn done() -> bool {
        watched().has(flag::DONE)
    }

    pub fn until_blocked(t: Tcb) {
        WATCHED.store(t.0, Relaxed);
        assert!(run_until(blocked, ms(5_000)), "the thread never blocked");
    }

    pub fn until_ended(t: Tcb) {
        WATCHED.store(t.0, Relaxed);
        assert!(run_until(done, ms(5_000)), "the thread never ended");
    }

    pub fn scratch() -> Scratch {
        crate::ipc::testkit::scratch(21)
    }

    /// A thread that makes trap call `n` with x0 to x7 as `x`, then ends.
    pub fn call(n: u64, x: [u64; 8]) -> Spec {
        let [a, b, c, more @ ..] = x;
        Spec {
            args: [a, b, c],
            more,
            call: n,
            ..Spec::of(Program::TrapAll)
        }
    }

    /// Destroys `u`, whose context then gives its part of the core's share
    /// back: the share holds only a few.
    fn reap(u: &User) {
        cap::delete(u.thread);
        cap::delete(u.context);
    }

    /// The lines of `t`'s calls numbered after `since`, checked against
    /// `want` in order, after the call's number and core: `thread 0x…` and
    /// on. An earlier test's thread may have lain where `t` does, and its
    /// calls may still be in the ring.
    fn lines_after(since: u64, t: Tcb, want: &[&str]) {
        let mut n = 0;
        each(|core, e| {
            if e.thread.load(Relaxed) != t.0 || e.seq.load(Relaxed) <= since {
                return;
            }
            let line = describe(core, e);
            let mut start = Line::new();
            let _ = write!(
                start,
                "  {} core {core} thread {:#x} ",
                e.seq.load(Relaxed),
                t.0
            );
            let rest = line.as_str().strip_prefix(start.as_str());
            assert_eq!(rest, want.get(n).copied(), "call {n} of {:#x}", t.0);
            n += 1;
        });
        assert_eq!(n, want.len(), "{:#x}'s calls", t.0);
    }

    // The ring keeps each call with its registers, and its status once it
    // has ended, however it ends, and counts a long call's restarts in one
    // entry.
    crate::kernel_test!(recent_calls_are_kept_with_their_status, {
        let since = SEQ.load(Relaxed);
        let lines_are = |t: Tcb, want: &[&str]| lines_after(since, t, want);
        let mut sc = scratch();
        let s = space(&mut sc);
        let (es, _) = ec_obj(&mut sc);
        let ea = sc.addr_of(es);
        let text = |args: core::fmt::Arguments<'_>| {
            let mut l = Line::new();
            let _ = l.write_fmt(args);
            l
        };

        // One that ends at once, and one refused.
        let read = spawn_in(&mut sc, s, call(EC_READ, [ea, 1, 2, 3, 4, 5, 6, 7]));
        until_ended(read.tcb);
        let args = "0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7";
        let want = text(format_args!(
            "0x0303 eventcount/read({ea:#x}, {args}) = 0x0 ok"
        ));
        lines_are(read.tcb, &[want.as_str()]);
        reap(&read);
        let refused = spawn_in(&mut sc, s, call(EC_READ, FORCED_READ));
        until_ended(refused.tcb);
        lines_are(
            refused.tcb,
            &[
                "0x0303 eventcount/read(0xc71000000000000, 0xc711, 0xc712, 0xc713, 0xc714, 0xc715, 0xc716, 0xc717) = 0x4 invalid_capability",
            ],
        );

        reap(&refused);

        // Two that block. One ends when the count is advanced; the other's
        // registers are written, so it never has a status. Both are above
        // the thread that advances.
        let waits = |sc: &mut Scratch, target: u64| {
            let wait = Spec {
                priority: 20,
                ..call(EC_WAIT, [ea, target, 0, 0, 0, 0, 0, 0])
            };
            let u = spawn_in(sc, s, wait);
            until_blocked(u.tcb);
            u
        };
        let (one, two) = (waits(&mut sc, 1), waits(&mut sc, 2));
        let begun = |target: u64, end: &str| {
            text(format_args!(
                "0x0302 eventcount/wait({ea:#x}, {target:#x}, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0){end}"
            ))
        };
        for (u, target) in [(&one, 1), (&two, 2)] {
            lines_are(u.tcb, &[begun(target, " hasn't returned").as_str()]);
        }
        let advance = spawn_in(&mut sc, s, call(EC_ADVANCE, [ea, 0, 0, 0, 0, 0, 0, 0]));
        // The waiter it wakes takes the core from the advance, whose own
        // thread isn't back at EL0 when the waiter has ended, and whose
        // status shows all the same.
        until_ended(one.tcb);
        let advanced = text(format_args!(
            "0x0301 eventcount/advance({ea:#x}, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0) = 0x0 ok"
        ));
        lines_are(advance.tcb, &[advanced.as_str()]);
        until_ended(advance.tcb);
        lines_are(advance.tcb, &[advanced.as_str()]);
        lines_are(one.tcb, &[begun(1, " = 0x0 ok").as_str()]);
        lines_are(two.tcb, &[begun(2, " hasn't returned").as_str()]);
        let regs = thread::read_registers(two.thread).unwrap();
        thread::write_registers(two.thread, &regs).unwrap();
        lines_are(two.tcb, &[begun(2, " ended without a status").as_str()]);
        for u in [&one, &two, &advance] {
            reap(u);
        }

        // A long call, made again at every preemption point.
        let (e, _) = endpoint_obj(&mut sc);
        let full = sc.make(ObjectType::CNode(9));
        for i in 0..512 {
            cap::copy(e, slots_of(full).offset(i)).unwrap();
        }
        let fa = sc.addr_of(full);
        let restarts = this_core().stats.restarts;
        FORCE_PREEMPT.store(true, Relaxed);
        let long = spawn_in(&mut sc, s, call(DELETE, [fa, 0, 0, 0, 0, 0, 0, 0]));
        WATCHED.store(long.tcb.0, Relaxed);
        let ended = run_until(done, ms(10_000));
        FORCE_PREEMPT.store(false, Relaxed);
        assert!(ended, "the delete didn't end");
        let restarts = this_core().stats.restarts - restarts;
        assert!(restarts > 1, "{restarts} restarts");
        // No other thread made a call meanwhile, so its last is the count's.
        let last = SEQ.load(Relaxed);
        let want = text(format_args!(
            "0x0702 cnode/delete({fa:#x}, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0) = 0x0 ok, made again {restarts} times, last as {last}"
        ));
        lines_are(long.tcb, &[want.as_str()]);
        testkit::finish(sc);
    });

    // A full ring drops its oldest call, and a dropped call's end changes
    // nothing. The report has a line a call, in order, and none of the
    // strings the test harness and `symbolize` match.
    crate::kernel_test!(the_ring_keeps_the_last_calls, {
        let mut sc = scratch();
        let (_, old) = idle_thread(&mut sc, 10);
        let (_, t) = idle_thread(&mut sc, 10);
        let set = |t: Tcb, x0: u64| t.with(|b| b.ctx.x[0] = x0);
        set(old, 0xc71);
        dispatched(old, kabi::call::EVENTCOUNT_READ, false);
        assert!(running(old).is_some());
        for i in 0..CALLS as u64 {
            set(t, i);
            dispatched(t, kabi::call::EVENTCOUNT_READ, false);
            ended(t, 0);
        }
        assert!(running(old).is_none(), "a dropped call is still running");
        ended(old, 0x4);
        forgotten(old);
        let mut n = 0;
        let here = this_core().index;
        let mut seq = 0;
        each(|core, e| {
            assert!(e.seq.load(Relaxed) > seq, "out of order");
            seq = e.seq.load(Relaxed);
            if core == here {
                let at = (e.thread.load(Relaxed), e.x[0].load(Relaxed));
                assert_eq!(at, (t.0, n));
                assert_eq!((e.state.load(Relaxed), e.status.load(Relaxed)), (ENDED, 0));
                n += 1;
            }
        });
        assert_eq!(n, CALLS as u64);
        assert_eq!(seq, SEQ.load(Relaxed), "the last call isn't the last line");

        let (mut count, mut first, mut last) = (0, false, false);
        lines(|l| {
            first |= count == 0 && l == FIRST_LINE;
            last = l == LAST_LINE;
            count += 1;
            assert!(
                !l.contains("FAILED") && !l.contains("KERNEL PANIC") && !l.contains("+0x"),
                "{l}"
            );
        });
        assert!(first && last && count >= CALLS + 2, "{count} lines");
        testkit::finish(sc);
    });
}
