// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Ending the process (kernel specification K81).
//!
//! A process ends itself with a deliberate fault: `brk #0x0e00`, the
//! immediate the runtime keeps for exit, with the status in `x0`. The
//! fault goes to its manager's badged fault endpoint (ADR 0061, rule 5),
//! as a debug fault whose syndrome carries the immediate, and the manager
//! reads `x0` through the full-right thread capability it kept, then
//! tears the process down. It needs no kernel call and no thread right.
//!
//! A panic exits the same way with status [`PANIC`], Rust `std`'s panic
//! code, and in `x1` and `x2` the address and length of a short message
//! on the panicking thread's stack, which the manager may read while the
//! thread stays stopped. A failed start exits with [`START_FAILED`] and the
//! reason's code in `x1` ([`crate::start::Failure::code`]).
//!
//! **Which thread.** Any thread may exit or panic, and every thread the
//! runtime makes shares the main thread's badged fault endpoint
//! ([`crate::thread::Builder`]). The fault message names no thread and
//! carries no `x0`, and the manager holds a capability to the main thread
//! alone. So the manager takes `x0` to `x2` as the status only when the
//! main thread is stopped at the very `brk` the fault names: its program
//! counter is the fault's. Otherwise another thread ended the process,
//! and its status is unknown ([`ending`], [`Ending::Elsewhere`]). The
//! manager tears the process down either way. A program that wants its
//! status seen exits from its main thread.
//!
//! The immediate collides with no other `brk` in ASPIS: the kernel uses
//! `brk #0`, the kernel's EL0 test program `brk #1`, LLVM's trap `#0x1`,
//! its debug trap `#0xf000`, and GCC's trap `#0x3e8`.

/// The `brk` immediate kept for exit.
pub const EXIT_IMMEDIATE: u16 = 0x0e00;

/// A panic's status.
pub const PANIC: u64 = 101;

/// The status of a start that failed before `main`.
pub const START_FAILED: u64 = 102;

/// The status of a process that ends because its machine was restored or
/// resumed, or because nobody can say any more whether it was: it held a secret
/// from before. The root server doesn't count such an end toward the bound of
/// restarts, if it has seen a restore since it spawned the process (ADR 0082,
/// rule 1).
pub const RESTORED: u64 = 5;

/// The exception class of a `brk` from AArch64 in `ESR_EL1` (Arm ARM,
/// D23.2.41: `BRK` instruction execution in AArch64 state).
const EC_BRK64: u64 = 0x3c;

/// Whether a fault's syndrome, `ESR_EL1` as the fault message carries it,
/// is the exit `brk`: what a manager checks before reading the status
/// from `x0`.
pub const fn is_exit(esr: u64) -> bool {
    (esr >> 26) & 0x3f == EC_BRK64 && esr & 0xffff == EXIT_IMMEDIATE as u64
}

/// How a process ended, as its manager reads it (K81; module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// The main thread exited: `status` from `x0`, and `x1` and `x2`,
    /// which hold a panic's message address and length, or a failed
    /// start's code in `x1`.
    Exit { status: u64, x1: u64, x2: u64 },
    /// An exit `brk`, but the main thread isn't stopped at it: another
    /// thread exited or panicked, and its status is unknown.
    Elsewhere,
    /// Not an exit: some other fault.
    Fault,
}

/// How a process ended (module docs): `site_pc` and `esr` are the fault
/// message's program counter and syndrome; `main_pc` and `main_x`, `x0`
/// to `x2`, the main thread's, read with `thread/read_registers` after
/// the fault arrived. The status is the main thread's only when its
/// program counter is the fault's. If two threads exited through the
/// same `brk`, and the main thread is one of them, the status is the main
/// thread's.
pub const fn ending(site_pc: u64, esr: u64, main_pc: u64, main_x: [u64; 3]) -> Ending {
    if !is_exit(esr) {
        Ending::Fault
    } else if main_pc != site_pc {
        Ending::Elsewhere
    } else {
        Ending::Exit {
            status: main_x[0],
            x1: main_x[1],
            x2: main_x[2],
        }
    }
}

/// Ends the process with `status` (module docs). It never returns: if
/// anything resumed the thread, it would trap again. Called from a thread
/// other than the main thread, it still ends the process, but its manager
/// can't read `status` ([`Ending::Elsewhere`]).
#[cfg(target_os = "none")]
pub fn exit(status: u64) -> ! {
    trap(status, 0, 0)
}

/// Ends the process with [`START_FAILED`] and `code` in `x1`.
#[cfg(target_os = "none")]
pub(crate) fn start_failed(code: u64) -> ! {
    trap(START_FAILED, code, 0)
}

/// A panic function for [`crate::entry!`]: formats the panic's location
/// and message into a buffer on the stack, and exits with [`PANIC`], the
/// buffer's address in `x1` and its length in `x2` (module docs).
#[cfg(target_os = "none")]
pub fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    fail(info.location(), format_args!("{}", info.message()))
}

/// Ends the process as a panic does, with [`PANIC`], for `text` at `place`:
/// for a program whose panic handler is `std`'s (C26a), which gives no
/// `PanicInfo`.
#[cfg(target_os = "none")]
pub fn fail(place: Option<&core::panic::Location<'_>>, text: core::fmt::Arguments<'_>) -> ! {
    use core::fmt::Write as _;
    let mut m = Message {
        bytes: [0; MESSAGE_LEN],
        len: 0,
        full: false,
    };
    // A message too long is cut short: `Message` takes what fits.
    let _ = match place {
        Some(l) => write!(m, "{}:{}: {text}", l.file(), l.line()),
        None => write!(m, "{text}"),
    };
    let message = core::hint::black_box(&m.bytes);
    trap(
        PANIC,
        message.as_ptr().expose_provenance() as u64,
        m.len as u64,
    )
}

/// The longest panic message kept, in octets: a panic's `x2` is at most
/// this.
pub const MESSAGE_LEN: usize = 256;

/// A buffer `core::fmt` writes into, which keeps what fits.
#[cfg(target_os = "none")]
struct Message {
    bytes: [u8; MESSAGE_LEN],
    len: usize,
    /// Whether a write was cut short: nothing after it is kept.
    full: bool,
}

#[cfg(target_os = "none")]
impl core::fmt::Write for Message {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.full {
            return Ok(());
        }
        // A cut falls on a character boundary, so the message stays
        // UTF-8.
        let room = MESSAGE_LEN - self.len;
        let n = if s.len() <= room {
            s.len()
        } else {
            self.full = true;
            s.floor_char_boundary(room)
        };
        if let (Some(d), Some(src)) = (
            self.bytes.get_mut(self.len..self.len + n),
            s.as_bytes().get(..n),
        ) {
            d.copy_from_slice(src);
            self.len += n;
        }
        Ok(())
    }
}

/// Executes the exit `brk` with `x0`, `x1` and `x2`, forever.
#[cfg(target_os = "none")]
fn trap(x0: u64, x1: u64, x2: u64) -> ! {
    loop {
        // SAFETY: `brk` with the exit immediate takes the thread out
        // through its fault endpoint (K81); it reads `x0` to `x2` and
        // writes no memory. If anything resumed the thread, it would
        // come back here and trap again. The immediate is
        // `EXIT_IMMEDIATE`. `readonly`, not `nomem`: the manager reads a
        // panic's message through `x1` while the thread is stopped here,
        // so the compiler must keep the buffer's stores before it.
        unsafe {
            core::arch::asm!(
                "brk #0x0e00",
                in("x0") x0,
                in("x1") x1,
                in("x2") x2,
                options(readonly, nostack),
            );
        }
    }
}
