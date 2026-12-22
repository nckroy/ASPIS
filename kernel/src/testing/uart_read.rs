// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The UART read: how the root server's boot monitor hears the serial line
//! (test builds only; C19a; ADR 0073, rule 12; kernel specification K92).
//!
//! `svc #0x1f01` (`kabi::TEST_UART_READ`) from a thread of the root
//! server's ([`crate::root::owns_thread`]), at any address: like the test
//! trap, it is no method and has no library function, since the library is
//! one binary for both flavors. From any other thread, and in a production
//! kernel, it is an unknown system call. `cargo xtask check-production`
//! refuses a production image that holds the instruction.
//!
//! It takes no arguments and never waits. It takes what the UART's receive
//! FIFO holds, at most 32 octets:
//!
//! | Register | After |
//! |---|---|
//! | x0 | The status: ok, or "invalid argument" on a machine with no UART |
//! | x1 | The number of octets, 0 to 32; bit 63 set if the UART lost some since the last read |
//! | x2 to x5 | The octets, little-endian, zero past the last |
//!
//! No interrupt and no buffer of the kernel's stand behind it: what comes
//! faster than the caller polls is lost once the FIFO is full, and bit 63
//! says so.

use crate::sched::object::Tcb;
use kipc::msg::Status;

/// x1's bit for octets lost.
const OVERRUN: u64 = 1 << 63;

/// Takes `t`'s `svc` with immediate `imm`, before the dispatch, if it is
/// the UART read and `t` may make it. Returns whether it took the call.
pub fn takes(t: Tcb, imm: u64) -> bool {
    if imm != u64::from(kabi::TEST_UART_READ) || !crate::root::owns_thread(t) {
        return false;
    }
    let mut octets = [0u8; 32];
    let (status, count) = match crate::uart::read(&mut octets) {
        Some((n, lost)) => (Status::Ok, n as u64 | if lost { OVERRUN } else { 0 }),
        None => (Status::InvalidArgument, 0),
    };
    t.with(|b| {
        b.ctx.x[0] = status as u64;
        b.ctx.x[1] = count;
        for (x, w) in b.ctx.x[2..6].iter_mut().zip(octets.as_chunks::<8>().0) {
            *x = u64::from_le_bytes(*w);
        }
    });
    true
}
