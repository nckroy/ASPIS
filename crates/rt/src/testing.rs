// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test trap, for test programs only (ADR 0036, rules 6 and 8; kernel
//! specification, "The test trap"; C17b).
//!
//! A test program, such as the test root program and the children it
//! spawns, reports values into the test log and ends through the kernel's
//! test trap: `svc #0x7e57` with the trap's call number in `x8`, REPORT
//! (2) with the value in `x0`, and END (0). The module exists only in test
//! builds (`cfg(aspis_test_build)`), for the target.
//!
//! **The marker.** `cargo xtask check-production` refuses a production
//! image that holds the test trap's `svc` or a test marker. This module's
//! marker, `ASPIS-RT-TESTING`, lies in its own section,
//! `.aspis_test_marker`. `#[used]` keeps it through the compiler,
//! link-time optimization and `--gc-sections`: rustc emits a `#[used]`
//! static's section with `SHF_GNU_RETAIN` on ELF, which the linker never
//! collects. So every test-build program that links aspis-rt carries the
//! marker in a loaded segment, whether or not it can reach the trap, and
//! the production check finds it; `cargo xtask`'s test-image check relies
//! on that for the test child, which never calls the trap. [`report`] and
//! [`end`] also read one octet of it with a volatile read, a second guard
//! should a toolchain ever drop the retain flag.

/// The marker (module docs).
#[unsafe(link_section = ".aspis_test_marker")]
#[used]
static MARKER: [u8; 16] = *b"ASPIS-RT-TESTING";

/// The trap's call numbers (`kernel/src/testing/trap.rs`).
const END: u64 = 0;
const REPORT: u64 = 2;

/// Reads one octet of the marker, so the marker stays in the program.
fn touch() {
    // SAFETY: a read of a static's first octet.
    let _ = unsafe { core::ptr::read_volatile(MARKER.as_ptr()) };
}

/// Reports `value` into the test log.
pub fn report(value: u64) {
    touch();
    // SAFETY: the test trap's REPORT reads x0 and x8 and returns a status
    // in x0; it touches none of the program's memory. The registers the
    // C ABI lets a call clobber are marked clobbered.
    unsafe {
        core::arch::asm!(
            "svc #0x7e57",
            inout("x0") value => _,
            inout("x8") REPORT => _,
            clobber_abi("C"),
        );
    }
}

/// Ends the test program: the thread suspends itself. It never returns:
/// if anything resumed the thread, it would end again.
pub fn end() -> ! {
    touch();
    loop {
        // SAFETY: the test trap's END suspends the calling thread; it
        // reads x8 and touches no memory.
        unsafe {
            core::arch::asm!(
                "svc #0x7e57",
                inout("x8") END => _,
                clobber_abi("C"),
            );
        }
    }
}

/// A panic function for [`crate::entry!`] in test programs: reports
/// `u64::MAX`, then the panic's message as up to 32 little-endian words,
/// then ends, so the kernel's test sees the failure rather than a hang.
pub fn fail(info: &core::panic::PanicInfo<'_>) -> ! {
    use core::fmt::Write as _;
    report(u64::MAX);
    let mut m = Words {
        bytes: [0; MESSAGE],
        len: 0,
        full: false,
    };
    let _ = match info.location() {
        Some(l) => write!(m, "{}:{}: {}", l.file(), l.line(), info.message()),
        None => write!(m, "{}", info.message()),
    };
    for w in m.bytes.as_chunks::<8>().0.iter().take(m.len.div_ceil(8)) {
        report(u64::from_le_bytes(*w));
    }
    end()
}

/// The longest message [`fail`] reports, in octets: 32 words.
const MESSAGE: usize = 256;

/// The first [`MESSAGE`] octets `core::fmt` writes.
struct Words {
    bytes: [u8; MESSAGE],
    len: usize,
    /// Whether a write was cut short: nothing after it is kept.
    full: bool,
}

impl core::fmt::Write for Words {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.full {
            return Ok(());
        }
        // A cut falls on a character boundary, so the message stays
        // UTF-8.
        let room = self.bytes.len() - self.len;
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
