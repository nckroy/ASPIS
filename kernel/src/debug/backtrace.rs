// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a panic prints after its message (ADR 0061, rule 2; kernel
//! specification K68, "The panic symbol table"):
//!
//! ```text
//! kernel build <64 hex digits>
//! backtrace, as offsets from the kernel's start:
//!   elr +0x0001a2c0 aspis_kernel::sched::run::foo+0x40   (kernel exceptions only)
//!   lr  +0x0001a1f8 aspis_kernel::sched::run::bar+0x18   (kernel exceptions only)
//!   #0  +0x0001a2c4 aspis_kernel::sched::run::baz+0x44
//!   #1  +0x0004011c kernel_main+0x1ec
//! ```
//!
//! - **The build ID** is the kernel symbols record's, or `unknown`.
//! - **Each address** prints as an offset from the kernel's start when it
//!   lies in the image ([`super::Addr`]), then, with a checked table, the
//!   symbol that holds it and how far in. `elr` is the exception's own
//!   address; `lr` and every frame print the call site, the return address
//!   less 4 (`aspis_kdebug::frames::call_site`), when it lies in the image.
//! - **Where the walk starts.** `aspis_exception` is entered by a branch,
//!   not a call, and never returns, so its own frame record holds the
//!   interrupted code's `x29` and `x30`. For a kernel exception, it stores
//!   this core's exception record first ([`record_exception`]): the
//!   exception's `ELR`, and the interrupted `x29` and `x30`. The report
//!   prints `elr` and `lr` from it, and the walk starts at that `x29`, so
//!   `#0` is the interrupted function's caller, and none of the panic
//!   machinery shows. For any other panic, the walk starts at the panic
//!   handler's own frame pointer, and skips the leading frames whose call
//!   sites lie in the panic handler or in a function whose name starts
//!   `core::`, such as `core::panicking::panic_fmt` and the helpers that
//!   panic for `unwrap` and slice indexing, up to the first frame outside
//!   them, so `#0` is the function that panicked. Without a table it can't
//!   name them, and skips none.
//! - **The walk** (`aspis_kdebug::frames::walk`) reads only this core's
//!   three stacks: the boot stack, between `__stack_guard_end` and
//!   `__stack_end`; the core's entry stack; and its emergency stack
//!   (`crate::sched::percore`). A secondary core starts on its entry stack,
//!   so there is no fourth. Records must lie in the stack that holds the
//!   first frame pointer, and rise; at most 32 frames print.
//!
//! Everything here runs in the panic path (ADR 0042, rule 7): no lock, no
//! allocation, and only stack buffers.

use aspis_kdebug::frames::{self, Frames, Stack, call_site};
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kirq::MAX_CORES;

use super::{Addr, offset, symbols};
use crate::log::Line;
use crate::sched::percore;

unsafe extern "C" {
    // The boot stack, from `link.ld`: right above its guard page.
    static __stack_guard_end: u8;
    static __stack_end: u8;
}

/// A kernel exception's record, per core: what the report prints for it
/// (module docs). `aspis_exception` never returns, so a record, once set,
/// is the core's last exception, and nothing clears it.
struct ExceptionRecord {
    set: AtomicBool,
    elr: AtomicU64,
    fp: AtomicU64,
    lr: AtomicU64,
}

static EXCEPTIONS: [ExceptionRecord; MAX_CORES] = [const {
    ExceptionRecord {
        set: AtomicBool::new(false),
        elr: AtomicU64::new(0),
        fp: AtomicU64::new(0),
        lr: AtomicU64::new(0),
    }
}; MAX_CORES];

/// Records this core's kernel exception: its `ELR`, and the interrupted
/// code's `x29` and `x30`, from the vector's frame. `aspis_exception`
/// calls it before its first `panic!`. Only this core writes its record,
/// and only its own panic path reads it.
pub fn record_exception(elr: u64, fp: u64, lr: u64) {
    if let Some(r) = EXCEPTIONS.get(percore::index()) {
        r.elr.store(elr, Ordering::Relaxed);
        r.fp.store(fp, Ordering::Relaxed);
        r.lr.store(lr, Ordering::Relaxed);
        r.set.store(true, Ordering::Release);
    }
}

/// This core's exception record: `ELR`, `x29` and `x30`.
fn exception() -> Option<(u64, u64, u64)> {
    let r = EXCEPTIONS.get(percore::index())?;
    r.set.load(Ordering::Acquire).then(|| {
        (
            r.elr.load(Ordering::Relaxed),
            r.fp.load(Ordering::Relaxed),
            r.lr.load(Ordering::Relaxed),
        )
    })
}

/// This core's stacks, which the walk may read (module docs).
fn stacks() -> [Stack; 3] {
    let boot = Stack {
        low: (&raw const __stack_guard_end) as u64,
        high: (&raw const __stack_end) as u64,
    };
    let i = percore::index();
    if i >= percore::mapped() {
        // Before `mm::init` maps the slots, only the boot stack exists.
        return [boot, Stack::NONE, Stack::NONE];
    }
    let entry = percore::stack_base(i);
    let emergency = percore::emergency_base(i);
    [
        boot,
        Stack {
            low: entry,
            high: entry + percore::ENTRY_STACK as u64,
        },
        Stack {
            low: emergency,
            high: emergency + percore::EMERGENCY_STACK,
        },
    ]
}

/// A panic's backtrace, collected once and printed to each of the panic
/// path's outputs.
pub struct Report {
    /// A kernel exception's `ELR` and `x30`.
    exception: Option<(u64, u64)>,
    frames: Frames,
}

/// Collects this core's backtrace (module docs). `handler_fp` is the panic
/// handler's frame pointer, and `handler` an address in the panic handler,
/// whose frames are skipped.
pub fn collect(handler_fp: u64, handler: u64) -> Report {
    let stacks = stacks();
    let read = |at: u64| {
        // SAFETY: the walk reads only the two 8-aligned words of a record
        // it checked lies inside one of `stacks`, this core's own, which
        // stay mapped for the kernel's life once they exist.
        Some(unsafe { core::ptr::read_volatile(at as *const u64) })
    };
    if let Some((elr, fp, lr)) = exception() {
        return Report {
            exception: Some((elr, lr)),
            frames: frames::walk(fp, &stacks, read, |_| false),
        };
    }
    let table = symbols::table();
    let symbol_of = |address: u64| {
        let t = table?;
        Some(t.lookup(offset(address)?)?.entry)
    };
    let handler_symbol = symbol_of(handler).map(|e| e.offset);
    // The leading frames only: the handler's, then `core`'s, such as
    // `core::panicking::panic_fmt` and `core::option::unwrap_failed`, up
    // to the first frame outside them. A `core` frame deeper in the chain
    // prints.
    let mut leading = true;
    let skip = move |ret: u64| {
        leading = leading
            && symbol_of(call_site(ret))
                .is_some_and(|e| Some(e.offset) == handler_symbol || e.name.starts_with("core::"));
        leading
    };
    Report {
        exception: None,
        frames: frames::walk(handler_fp, &stacks, read, skip),
    }
}

/// `ret`'s call site, when it lies in the image; else `ret` itself.
fn site(ret: u64) -> u64 {
    if offset(ret).is_some() {
        call_site(ret)
    } else {
        ret
    }
}

impl Report {
    /// The return addresses the walk found, innermost first.
    #[cfg_attr(not(aspis_test_build), allow(dead_code))]
    pub fn frames(&self) -> &[u64] {
        self.frames.as_slice()
    }

    /// Calls `f` with each line of the report, in order (module docs).
    pub fn lines(&self, mut f: impl FnMut(&str)) {
        let mut line = Line::new();
        let _ = write!(line, "kernel build ");
        match symbols::build_id() {
            Some(id) => {
                for b in id {
                    let _ = write!(line, "{b:02x}");
                }
            }
            None => {
                let _ = write!(line, "unknown");
            }
        }
        f(line.as_str());
        f("backtrace, as offsets from the kernel's start:");
        if let Some((elr, lr)) = self.exception {
            f(entry(&mut line, format_args!("elr"), elr));
            f(entry(&mut line, format_args!("lr "), site(lr)));
        }
        for (i, &ret) in self.frames.as_slice().iter().enumerate() {
            f(entry(&mut line, format_args!("#{i:<2}"), site(ret)));
        }
    }
}

/// One address's line, in `line`: its label, the address as an offset,
/// and the symbol that holds it, if the table names one.
fn entry<'a>(line: &'a mut Line, label: core::fmt::Arguments<'_>, address: u64) -> &'a str {
    *line = Line::new();
    let _ = write!(line, "  {label} {}", Addr(address));
    if let Some(found) = symbols::table().and_then(|t| offset(address).and_then(|o| t.lookup(o))) {
        let _ = write!(line, " {}+{:#x}", found.entry.name, found.delta);
    }
    line.as_str()
}
