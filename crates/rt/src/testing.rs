// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test trap, for test programs only (ADR 0036, rules 6 and 8; kernel
//! specification, "The test trap"; C17b).
//!
//! A test program, such as the test root program and the children it
//! spawns, reports values into the test log and ends through the kernel's
//! test trap: `svc #0x7e57` with the trap's call number in `x8`, REPORT
//! (2) with the value in `x0`, and END (0). The kernel-call fuzzer's
//! supervisor also raises interrupts with it, SPI_PEND (68) and MSI_WRITE
//! (70), and its REPORTs carry an argument in `x1` ([`tell`]). The test root
//! program asks where memory lies, PHYSICAL (73), and a client of the display
//! driver makes the kernel panic, PANIC (74). The module exists only in test
//! builds (`cfg(aspis_test_build)`), for the target.
//!
//! The root server also reads the serial line with an `svc` of its own,
//! `svc #0x1f01` ([`uart_read`]; K92).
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
const SPI_PEND: u64 = 68;
const MSI_WRITE: u64 = 70;
const PHYSICAL: u64 = 73;
const PANIC: u64 = 74;

/// Reads one octet of the marker, so the marker stays in the program.
fn touch() {
    // SAFETY: a read of a static's first octet.
    let _ = unsafe { core::ptr::read_volatile(MARKER.as_ptr()) };
}

/// Makes the trap's call `number` with `x0` and `x1`, and returns its x0.
fn trap(number: u64, x0: u64, x1: u64) -> u64 {
    trap2(number, x0, x1).0
}

/// [`trap`], with the x1 it returns too.
fn trap2(number: u64, x0: u64, x1: u64) -> (u64, u64) {
    touch();
    let (status, result);
    // SAFETY: the trap's calls this module makes read x0, x1 and x8 and
    // return a status in x0; they touch none of the program's memory. The
    // registers the C ABI lets a call clobber are marked clobbered.
    unsafe {
        core::arch::asm!(
            "svc #0x7e57",
            inout("x0") x0 => status,
            inout("x1") x1 => result,
            inout("x8") number => _,
            clobber_abi("C"),
        );
    }
    (status, result)
}

/// Reports `value` into the test log.
pub fn report(value: u64) {
    trap(REPORT, value, 0);
}

/// Tells a kernel in fuzz mode `word`, one of `aspis_kfuzz::reports`', with
/// its argument (C71; `kernel/src/testing/fuzz.rs`).
pub fn tell(word: u64, argument: u64) {
    trap(REPORT, word, argument);
}

/// The virtual count, read without a call. The barriers keep the read
/// between the instructions around it.
pub fn count() -> u64 {
    let c: u64;
    // SAFETY: reads a counter EL0 may read, and no memory.
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", "isb", out(reg) c, options(nostack)) };
    c
}

/// How often [`count`] counts in a second.
pub fn frequency() -> u64 {
    let f: u64;
    // SAFETY: as for `count`.
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    f
}

/// Raises the shared interrupt `intid`, as a device's line would. Returns
/// the kernel's status.
pub fn raise_spi(intid: u32) -> u64 {
    trap(SPI_PEND, u64::from(intid), 0)
}

/// Raises the message-signaled interrupt whose handler's capability is at
/// `handler`, as its device would. Returns the kernel's status.
pub fn raise_msi(handler: u64) -> u64 {
    trap(MSI_WRITE, handler, 0)
}

/// What [`uart_read`] returns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UartInput {
    /// The octets, zero past [`len`](Self::len).
    pub octets: [u8; 32],
    /// How many there are, 0 to 32.
    pub len: usize,
    /// Whether the UART lost some since the last read, for want of a
    /// reader: at the end of these octets, or before a later read's.
    pub overrun: bool,
}

/// Takes what the serial line has received, at most 32 octets, without
/// waiting (C19a; kernel specification K92; `kernel/src/testing/uart_read.rs`).
/// None come on a machine with no UART. Only the root server's threads may
/// call it: any other thread faults with an unknown system call.
pub fn uart_read() -> UartInput {
    touch();
    let (status, count): (u64, u64);
    let mut w = [0u64; 4];
    // SAFETY: the call takes no arguments, returns in x0 to x5, and touches
    // none of the program's memory. The registers the C ABI lets a call
    // clobber are marked clobbered.
    unsafe {
        core::arch::asm!(
            "svc #0x1f01",
            lateout("x0") status,
            lateout("x1") count,
            lateout("x2") w[0],
            lateout("x3") w[1],
            lateout("x4") w[2],
            lateout("x5") w[3],
            clobber_abi("C"),
        );
    }
    let mut r = UartInput::default();
    if status != 0 {
        return r;
    }
    for (o, w) in r.octets.as_chunks_mut::<8>().0.iter_mut().zip(w) {
        *o = w.to_le_bytes();
    }
    r.len = (count & !OVERRUN) as usize;
    r.overrun = count & OVERRUN != 0;
    r
}

/// [`uart_read`]'s bit for octets lost, in the count.
const OVERRUN: u64 = 1 << 63;

/// The physical address of page `page` of the untyped memory or the memory
/// object at `capability`, or `None` where the kernel refuses to say. No
/// call tells a program this: where a device's registers lie comes from the
/// startup block's RANGES record (C19a), and a driver needs its memory's own
/// address for nothing.
pub fn physical(capability: u64, page: u64) -> Option<u64> {
    match trap2(PHYSICAL, capability, page) {
        (0, at) => Some(at),
        _ => None,
    }
}

/// Has the kernel panic, with `forced by the test trap`, whatever else runs
/// (C24). A test build then ends QEMU, unless the kernel's argument
/// `test.on-panic=halt` says otherwise. It returns only from a kernel that
/// doesn't know the call.
pub fn panic_kernel() {
    trap(PANIC, 0, 0);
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

/// Writes zeros into all of the main thread's stack that is free now, so that
/// [`stack_used`] then says how deep the stack went since (C26a). It makes
/// every page of the stack resident. On another thread it does nothing.
pub fn clear_stack() {
    let Some((base, _)) = crate::thread::main_stack() else {
        return;
    };
    // SAFETY: it writes from the lowest address of the stack that this thread
    // runs on, which is page-aligned, up to the stack pointer, a multiple of
    // 16. Below the stack pointer nothing lives: AAPCS64 lets no one keep
    // anything there, no signal runs on this stack, and this block pushes
    // nothing itself.
    unsafe {
        core::arch::asm!(
            "mov {sp}, sp",
            "2:",
            "cmp {at}, {sp}",
            "b.hs 3f",
            "stp xzr, xzr, [{at}], #16",
            "b 2b",
            "3:",
            at = inout(reg) base => _,
            sp = out(reg) _,
        );
    }
}

/// The octets of the main thread's stack from its top down to the lowest one
/// that isn't zero: how deep the stack went since [`clear_stack`], or since
/// the thread's start. **A deep frame that writes nothing, or only zeros, at
/// its end isn't seen,** so whoever holds a bound to it leaves a margin. None
/// on another thread.
pub fn stack_used() -> Option<u64> {
    let (base, size) = crate::thread::main_stack()?;
    let words = (0..size / 8).map(|n| base + n * 8);
    let mut deep = words.skip_while(|&at| {
        // SAFETY: a word of the stack that this thread runs on, which its
        // creator mapped for the thread's life. Below the stack pointer no
        // object lives, so no other access is in its way; above it, this
        // only reads, and what it reads is only compared with zero.
        let word =
            unsafe { core::ptr::with_exposed_provenance::<u64>(at as usize).read_volatile() };
        word == 0
    });
    Some(deep.next().map_or(0, |at| base + size - at))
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
