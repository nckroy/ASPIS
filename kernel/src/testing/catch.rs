// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Catching a panic a test expects (test builds only; C71).
//!
//! The kernel aborts on a panic, so a check that panics couldn't be shown
//! to work by a test. [`panics`] runs a function that must panic, and
//! returns the panic's message: it saves the test body's callee-saved
//! registers and stack pointer, and the panic handler, before it does
//! anything else, asks [`caught`] whether this core expects a panic. If
//! so, `caught` keeps the message and goes back to [`panics`], which
//! returns as if the function had.
//!
//! The function runs on the caller's stack, under the kernel lock the test
//! body holds, with the test body's exception masks. The panic handler
//! masks every exception first, SErrors too, which a test body leaves
//! unmasked (K77), so [`panics`] puts the masks back as they were: the
//! tests that follow must still take an SError where it happens.
//! Nothing else the function had begun is undone: it must hold nothing that needs
//! dropping, and change no state the next test relies on. Nor may it take
//! a kernel exception: that panic would be caught too, but it would leave
//! this core's exception record set, and a later report's backtrace would
//! start from it (`crate::debug::backtrace`).

use crate::log::Line;
use crate::mm::BootCell;
use crate::sched::percore;
use core::arch::global_asm;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicUsize, Ordering};

/// x19 to x28, `sp` and d8 to d15: what the AAPCS64 asks a callee to keep,
/// less x29 and x30, which lie on the stack.
type Saved = [u64; 19];

static SAVED: BootCell<Saved> = BootCell::new([0; 19]);
static MESSAGE: BootCell<Line> = BootCell::new(Line::new());
static RUN: BootCell<Option<fn()>> = BootCell::new(None);
/// The core that expects a panic, plus one; 0 for none.
static EXPECTING: AtomicUsize = AtomicUsize::new(0);

global_asm!(
    ".section .text.aspis_catch, \"ax\"",
    // aspis_catch(save): saves the caller's callee-saved registers and
    // stack pointer, and calls aspis_catch_run. It returns 0 when that
    // returns, and 1 when aspis_catch_leave restores them.
    ".global aspis_catch",
    "aspis_catch:",
    "    stp x29, x30, [sp, #-16]!",
    "    mov x29, sp",
    "    stp x19, x20, [x0, #0]",
    "    stp x21, x22, [x0, #16]",
    "    stp x23, x24, [x0, #32]",
    "    stp x25, x26, [x0, #48]",
    "    stp x27, x28, [x0, #64]",
    "    str x29, [x0, #80]",
    "    stp d8, d9, [x0, #88]",
    "    stp d10, d11, [x0, #104]",
    "    stp d12, d13, [x0, #120]",
    "    stp d14, d15, [x0, #136]",
    "    bl aspis_catch_run",
    "    mov x0, #0",
    "    ldp x29, x30, [sp], #16",
    "    ret",
    // aspis_catch_leave(save): back into aspis_catch's caller.
    ".global aspis_catch_leave",
    "aspis_catch_leave:",
    "    ldp x19, x20, [x0, #0]",
    "    ldp x21, x22, [x0, #16]",
    "    ldp x23, x24, [x0, #32]",
    "    ldp x25, x26, [x0, #48]",
    "    ldp x27, x28, [x0, #64]",
    "    ldr x2, [x0, #80]",
    "    mov sp, x2",
    "    ldp d8, d9, [x0, #88]",
    "    ldp d10, d11, [x0, #104]",
    "    ldp d12, d13, [x0, #120]",
    "    ldp d14, d15, [x0, #136]",
    "    mov x0, #1",
    "    ldp x29, x30, [sp], #16",
    "    ret",
);

unsafe extern "C" {
    fn aspis_catch(save: *mut Saved) -> u64;
    fn aspis_catch_leave(save: *const Saved) -> !;
}

#[unsafe(no_mangle)]
extern "C" fn aspis_catch_run() {
    // SAFETY: [`panics`] wrote it on this core just before.
    if let Some(f) = unsafe { *RUN.get() } {
        f()
    }
}

/// Runs `f`, which must panic, and returns the panic's message (module
/// docs). Fails the test if `f` returns.
pub fn panics(f: fn()) -> Line {
    assert!(
        crate::smp::lock::in_kernel_state() || crate::smp::online_count() <= 1,
        "an expected panic outside a test body"
    );
    // SAFETY: the boot core's test body is the only user of the module's
    // cells, with the panic handler on the same core, which runs later.
    unsafe { *RUN.get_mut() = Some(f) };
    let me = percore::index() + 1;
    assert_eq!(
        EXPECTING.swap(me, Ordering::Relaxed),
        0,
        "an expected panic inside another"
    );
    let masks = crate::sched::boot::daif();
    // SAFETY: the save area is this module's own, and this frame is live
    // until `aspis_catch` returns, either way, with every callee-saved
    // register as it was.
    let caught = unsafe { aspis_catch(SAVED.get_mut()) };
    EXPECTING.store(0, Ordering::Relaxed);
    // SAFETY: PSTATE's exception masks only, as this test body had them.
    unsafe { core::arch::asm!("msr daif, {}", in(reg) masks, options(nomem, nostack)) };
    assert!(caught == 1, "a panic was expected, and none came");
    // SAFETY: `caught` wrote it on this core, and its reference died with
    // the frames the panic left behind.
    core::mem::replace(unsafe { MESSAGE.get_mut() }, Line::new())
}

/// Called by the panic handler first: if this core expects a panic, keeps
/// its message and returns to [`panics`]. Returns otherwise.
pub fn caught(p: &PanicInfo<'_>) {
    let me = percore::index() + 1;
    if EXPECTING
        .compare_exchange(me, 0, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    // SAFETY: `panics` waits on this core, in a frame below this one on the
    // same stack; it filled the save area, and it alone reads the message.
    unsafe {
        let _ = core::fmt::write(MESSAGE.get_mut(), format_args!("{}", p.message()));
        aspis_catch_leave(SAVED.get())
    }
}

// The test kernel's own checks are on (ADR 0036, rule 6): an overflow, a
// failed debug assertion, and, through them, `core`'s checks of what its
// unsafe functions require, each panics. `cargo xtask build` turns them on
// for the test kernel alone (`rustflags`), and nothing else would notice if
// it stopped.
crate::kernel_test!(the_test_kernel_has_its_checks_on, {
    use crate::sched::boot;
    use core::hint::black_box;
    let sees = |what: &str, message: crate::log::Line| {
        let message = message.as_str();
        assert!(
            message.contains(what),
            "\"{message}\" doesn't say \"{what}\""
        );
    };
    let masks = boot::daif();
    assert_eq!(masks & boot::DAIF_A, 0, "SErrors are masked in a test body");
    sees(
        "attempt to add with overflow",
        panics(|| {
            black_box(black_box(u64::MAX) + black_box(1));
        }),
    );
    sees(
        "attempt to subtract with overflow",
        panics(|| {
            black_box(black_box(0usize) - black_box(1));
        }),
    );
    sees(
        "a debug assertion",
        panics(|| debug_assert!(black_box(false), "a debug assertion")),
    );
    sees(
        "unsafe precondition(s) violated",
        panics(|| {
            let words = [1u64, 2];
            let one = black_box(&words[..1]);
            // SAFETY: none: index 1 is past the slice, which the check
            // this test looks for refuses before the read. If the check
            // were off, the read would land on the array's second word.
            black_box(unsafe { one.get_unchecked(black_box(1)) });
        }),
    );
    // And a caught panic leaves the exception masks as they were, and the
    // next one to be caught, or not, as usual.
    assert_eq!(boot::daif(), masks, "a caught panic changed the masks");
    assert_eq!(EXPECTING.load(Ordering::Relaxed), 0);
});
