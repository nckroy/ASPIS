// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The status check: every status a system call returns is one its
//! methods declare (test builds only; kernel specification K30; ADR 0059,
//! rule 2).
//!
//! The library returns a status a method doesn't declare as `aspis.rpc`'s
//! `internal` (`kinterface::status`), so a kernel status no method lists
//! reaches a program as a kernel and library out of step. This check
//! finds those mechanically. Its table is `kabi::DECLARED`, which `cargo
//! xtask idl` generates from the `[kernel]` interfaces' `error(...)`
//! lists and `deadline` parameters, the same source as the library's
//! `ERRORS` masks, and keeps current.
//!
//! - **When.** The dispatch ([`crate::syscall::run`]) records the call's
//!   number and the PC after its `svc` in the caller ([`dispatched`]), for
//!   every real call and every trap alias of one, the adapted ones
//!   included. The status reaches x0 when the call ends, which for a call
//!   that blocks is when its wait ends. So the exit path checks it as the
//!   thread returns to EL0 ([`returning`]): at the PC after the `svc`, x0
//!   is the call's status. A call made again from its `svc`, a restart or
//!   a retry, stays recorded until it ends. A write of the thread's
//!   registers or a fault forgets the record ([`forget`]), since x0 then
//!   holds no status.
//! - **Which method.** A call may serve methods on several interfaces,
//!   as `memory/map` and `device_memory/map` do; the table has a row for
//!   each. The kernel can't tell which stub made the call: any of them may
//!   name a target of any kind the call takes. So `cargo xtask idl`
//!   requires a call's rows to agree, and the check holds the call to
//!   what every row declares.
//! - **What passes.** What `kinterface::status::allowed` allows, a pure
//!   function tested on the host: ok; canceled or timed out from a call
//!   whose methods all take a `deadline` (`Declared::waits`); and any
//!   other status the library maps to something other than `internal`,
//!   through `kinterface::status::translate` with the declared mask and
//!   `kinterface::status::kind_of`, as the library's stubs do. Two methods
//!   of one interface that are one call, `job/lend` and
//!   `job/lend_memory`, pass only what both declare.
//! - **What fails.** Anything else is recorded, once per call and status,
//!   with the test that met it first, in a small fixed table, and printed
//!   at once. The test goes on. The runner's last test,
//!   `every_returned_status_is_declared` ([`final_check`]), fails the run
//!   if any was recorded, listing them all.
//!   In fuzz mode (C71; [`super::fuzz`]) the first one panics at once.
//! - **That it ran.** The last test also prints the calls no status was
//!   checked for, and the records dropped because the thread left its
//!   call elsewhere. When every test ran (no `test.only`), it fails the
//!   run if no status was checked, or no refusal: the tests provoke
//!   refusals on purpose, so either count at 0 means the check saw
//!   nothing.
//!
//! What this check sees of each call, its beginning, its end and its
//! status, it also tells the panic report's ring of recent calls
//! ([`super::ring`]). The ring wants a call's end as soon as there is one,
//! so the dispatch also calls [`made`] when the call's code has run.
//!
//! The record is the thread's spare scheduling word
//! (`crate::sched::object::SchedState::spare`): the call's number in bits
//! 48 to 63 and the PC in bits 0 to 47, or 0 for none. Retype zeroes a
//! thread, so a new one has none. A production kernel never writes it.

use crate::sched::object::{Tcb, Wait, flag};
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering::Relaxed};
use kinterface::status::{DELIVERED, allowed};

/// Where the call's number starts in the record.
const NUMBER_SHIFT: u32 = 48;
/// The PC's bits in the record.
const PC_MASK: u64 = (1 << NUMBER_SHIFT) - 1;

/// Records that `t` is making call `n`, before its dispatch (module docs).
pub fn dispatched(t: Tcb, n: u16) {
    let again = t.with(|b| {
        let pc = b.ctx.pc;
        let before = b.s.spare[0];
        b.s.spare[0] = if pc & !PC_MASK == 0 {
            u64::from(n) << NUMBER_SHIFT | pc
        } else {
            // EL0 code under a 48-bit space never has such a PC.
            DROPPED.fetch_add(1, Relaxed);
            0
        };
        // A call that has ended leaves no record, so the same one is a
        // call made again from its `svc`.
        before != 0 && before == b.s.spare[0]
    });
    super::ring::dispatched(t, n, again);
}

/// The dispatch of `t`'s call is over: tells the ring how it ended, if it
/// has ended (module docs). The status itself is checked later, as the
/// thread returns to EL0.
pub fn made(t: Tcb) {
    if t.has(flag::DEAD) {
        // It destroyed its own thread, and no one will read x0.
        super::ring::forgotten(t);
        return;
    }
    let (record, pc, x0) = t.with(|b| (b.s.spare[0], b.ctx.pc, b.ctx.x[0]));
    // One made again from its `svc` hasn't ended, nor has one that waits.
    if record != 0 && pc == record & PC_MASK {
        if t.wait() == Wait::None {
            super::ring::ended(t, x0);
        }
        super::fuzz::stopped(t, true);
    }
}

/// Forgets `t`'s record: its x0 no longer holds a call's status (module
/// docs).
pub fn forget(t: Tcb) {
    t.with(|b| b.s.spare[0] = 0);
    super::ring::forgotten(t);
}

/// Checks `t`'s call, if it has one that has ended, as `t` returns to EL0
/// (module docs).
pub fn returning(t: Tcb) {
    let (record, pc, x0) = t.with(|b| (b.s.spare[0], b.ctx.pc, b.ctx.x[0]));
    if record == 0 {
        return;
    }
    let after = record & PC_MASK;
    if pc == after.wrapping_sub(4) {
        // Made again from its `svc`: it hasn't ended.
        return;
    }
    if pc == after {
        super::ring::ended(t, x0);
        super::fuzz::stopped(t, false);
    }
    forget(t);
    if pc != after {
        // Left elsewhere, as a fault redirect does: x0 holds no status.
        DROPPED.fetch_add(1, Relaxed);
        return;
    }
    let n = (record >> NUMBER_SHIFT) as u16;
    CHECKED.fetch_add(1, Relaxed);
    if let Some(i) = kabi::call::ALL.iter().position(|&c| c == n) {
        SEEN[i / 64].fetch_or(1 << (i % 64), Relaxed);
    }
    if x0 != 0 {
        REFUSALS.fetch_add(1, Relaxed);
    }
    if !allowed(n, x0) {
        found(n, x0);
    }
}

/// The distinct statuses found, each `1 << 63 | number << 32 | status`,
/// in the order found; 0 for an unused entry. More than 32 are counted in
/// [`COUNT`] only.
static FOUND: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];
/// The test that met each entry of [`FOUND`] first: its name's pointer
/// and length, or null for none.
static FOUND_IN: [(AtomicPtr<u8>, AtomicUsize); 32] =
    [const { (AtomicPtr::new(core::ptr::null_mut()), AtomicUsize::new(0)) }; 32];
/// Every status found, counted each time.
static COUNT: AtomicU64 = AtomicU64::new(0);
/// Every status checked, and those that weren't ok.
static CHECKED: AtomicU64 = AtomicU64::new(0);
static REFUSALS: AtomicU64 = AtomicU64::new(0);
/// Records dropped unchecked: a call left elsewhere, or a PC past 48 bits.
static DROPPED: AtomicU64 = AtomicU64::new(0);
/// The calls a status was checked for: bit i for `kabi::call::ALL[i]`.
static SEEN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
const _: () = assert!(kabi::call::ALL.len() <= 128);

/// Records that call `n` returned `status`, which it doesn't declare, and
/// prints it the first time (module docs). Under the kernel lock.
fn found(n: u16, status: u64) {
    if super::fuzz::on() {
        // SAFETY: as below.
        line(n, status, unsafe { super::CURRENT });
        panic!("fuzz finding: call {n:#06x} returned {status:#x}, which it doesn't declare");
    }
    COUNT.fetch_add(1, Relaxed);
    let key = 1 << 63 | u64::from(n) << 32 | (status & 0xffff_ffff);
    for (e, (ptr, len)) in FOUND.iter().zip(&FOUND_IN) {
        match e.load(Relaxed) {
            k if k == key => return,
            0 => {
                e.store(key, Relaxed);
                // SAFETY: the boot core's runner writes it under the kernel
                // lock, which this core holds; the value is a `&'static
                // str` or none.
                let test = unsafe { super::CURRENT };
                if let Some(name) = test {
                    ptr.store(name.as_ptr().cast_mut(), Relaxed);
                    len.store(name.len(), Relaxed);
                }
                line(n, status, test);
                return;
            }
            _ => {}
        }
    }
}

/// The test that met the entry of [`FOUND`] at `ptr` and `len` first.
fn test_of(ptr: &AtomicPtr<u8>, len: &AtomicUsize) -> Option<&'static str> {
    let p = ptr.load(Relaxed);
    if p.is_null() {
        return None;
    }
    // SAFETY: [`found`] stored a `&'static str`'s pointer and length.
    Some(unsafe {
        core::str::from_utf8_unchecked(core::slice::from_raw_parts(p, len.load(Relaxed)))
    })
}

/// Prints one status found.
fn line(n: u16, status: u64, test: Option<&str>) {
    let code = status & !DELIVERED;
    let name = kipc::msg::Status::ALL
        .iter()
        .find(|s| **s as u64 == code)
        .map_or("not a status", |s| s.name());
    let mut out = crate::log::Line::new();
    let _ = core::fmt::write(
        &mut out,
        format_args!(
            "status check: call {n:#06x} returned {status:#x} ({name}), which it doesn't declare, in {}\n",
            test.unwrap_or("no test")
        ),
    );
    crate::uart::write(out.as_str());
}

/// The runner's last test: fails if any call returned a status it doesn't
/// declare, listing each, or if the check saw nothing in a full run
/// (module docs).
pub fn final_check() {
    let count = COUNT.load(Relaxed);
    let (checked, refusals) = (CHECKED.load(Relaxed), REFUSALS.load(Relaxed));
    let mut out = crate::log::Line::new();
    let _ = core::fmt::write(
        &mut out,
        format_args!(
            "status check: {checked} statuses checked, {refusals} of them not ok, {count} not declared, {} records dropped\n",
            DROPPED.load(Relaxed)
        ),
    );
    crate::uart::write(out.as_str());
    unchecked_calls();
    if super::only().is_none() {
        assert!(
            checked != 0 && refusals != 0,
            "the status check saw {checked} statuses and {refusals} refusals in a full run: it didn't run (kernel specification K30)"
        );
    }
    if count == 0 {
        return;
    }
    for (e, (ptr, len)) in FOUND.iter().zip(&FOUND_IN) {
        let k = e.load(Relaxed);
        if k != 0 {
            line((k >> 32) as u16, k & 0xffff_ffff, test_of(ptr, len));
        }
    }
    panic!(
        "{count} system-call statuses that no method of the call declares (kernel specification K30); the distinct ones are listed above"
    );
}

/// Prints the calls no status was checked for, on one line (module docs).
fn unchecked_calls() {
    let mut out = crate::log::Line::new();
    let _ = core::fmt::write(&mut out, format_args!("status check: calls not checked:"));
    let mut any = false;
    for (i, n) in kabi::call::ALL.iter().enumerate() {
        if SEEN[i / 64].load(Relaxed) & 1 << (i % 64) == 0 {
            any = true;
            let _ = core::fmt::write(&mut out, format_args!(" {n:#06x}"));
        }
    }
    let _ = core::fmt::write(
        &mut out,
        format_args!("{}\n", if any { "" } else { " none" }),
    );
    crate::uart::write(out.as_str());
}
