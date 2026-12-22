// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The PL011 UART the kernel's console also writes to (ADR 0009, rule 3).
//! It is found in the device tree; the firmware has already set it up.
//!
//! The kernel first writes to it through the bootstrap tables' boot window
//! ([`init`]). Once the kernel has its own tables, the UART is mapped in the
//! device window, and [`rebase`] moves the console there as soon as the
//! kernel has switched to them.
//!
//! The kernel reads it only in test builds, for the root server's boot
//! monitor ([`read`]; K92; `crate::testing::uart_read`).

use core::sync::atomic::{AtomicUsize, Ordering};

/// The UART's base address, in the boot window until [`rebase`], then in
/// the device window; zero until found.
static BASE: AtomicUsize = AtomicUsize::new(0);

const DR: usize = 0x00;
const FR: usize = 0x18;
const FR_BUSY: u32 = 1 << 3;
const FR_TXFF: u32 = 1 << 5;

/// What only reading needs (test builds only).
#[cfg(aspis_test_build)]
mod input {
    pub const LCR_H: usize = 0x2c;
    pub const CR: usize = 0x30;
    /// The data register's error bits: framing, parity and break errors,
    /// about the octet read, and an overrun, about octets lost after it.
    pub const DR_BAD: u32 = 0b111 << 8;
    pub const DR_OVERRUN: u32 = 1 << 11;
    pub const FR_RXFE: u32 = 1 << 4;
    pub const LCR_H_FEN: u32 = 1 << 4;
    pub const CR_UARTEN: u32 = 1 << 0;
    pub const CR_LBE: u32 = 1 << 7;
    pub const CR_TXE: u32 = 1 << 8;
    pub const CR_RXE: u32 = 1 << 9;
}

/// The `(base, size)` of the PL011 the kernel drives ([`node`]): the one
/// `/chosen/stdout-path` names, else the first enabled one. `None`
/// if there is none. An error if there is one whose physical address the
/// kernel can't read for certain: it must neither write to a wrong address
/// nor give its UART away ([`crate::mm::devices`]).
pub fn find(fdt: &fdt::Fdt<'_>) -> Result<Option<(u64, u64)>, crate::mm::FindError> {
    let Some(node) = node(fdt) else {
        return Ok(None);
    };
    const WHAT: &str = "the UART";
    let Some(reg) = crate::mm::physical_reg(fdt, node, WHAT)?.next() else {
        return Err(crate::mm::FindError::NoReg(WHAT));
    };
    let base = reg.starting_address as u64;
    Ok((base != 0).then_some((base, reg.size.unwrap_or(4096) as u64)))
}

/// The node of the PL011 the kernel drives ([`find`]): the enabled one
/// `/chosen/stdout-path` names, by path or alias, with any ':' options
/// dropped ([`kirq::dt::stdout_path`]); else the first enabled one in the
/// device tree. C13b reserves its SPI, so no handler takes the kernel's own
/// line, and `mm::devices` withholds its frame. The device-tree crate's own
/// `stdout()` keeps the options, so "serial0:115200n8" would name nothing,
/// and its `find_compatible` ignores `status`.
pub fn node<'b, 'a>(fdt: &'b fdt::Fdt<'a>) -> Option<fdt::node::FdtNode<'b, 'a>> {
    let pl011 = |n: &fdt::node::FdtNode<'b, 'a>| {
        n.compatible()
            .is_some_and(|c| c.all().any(|s| s == "arm,pl011"))
            && kirq::dt::is_enabled(n.property("status").map(|p| p.value))
    };
    let chosen = fdt
        .find_node("/chosen")
        .and_then(|c| c.property("stdout-path"))
        .and_then(|p| kirq::dt::stdout_path(p.value))
        .and_then(|path| fdt.find_node(path))
        .filter(|n| pl011(n));
    chosen.or_else(|| fdt.all_nodes().find(|n| pl011(n)))
}

/// Starts writing to the UART, which `map` maps as device memory and
/// returns the address of. Does nothing if there is no UART the kernel can
/// drive.
pub fn init(fdt: &fdt::Fdt<'_>, map: impl FnOnce(u64, u64) -> Option<u64>) {
    if let Ok(Some((base, size))) = find(fdt)
        && let Some(va) = map(base, size)
    {
        BASE.store(va as usize, Ordering::Release);
    }
}

/// Moves the console to the UART's address in the device window, which the
/// kernel's own tables map as device memory.
pub fn rebase(va: u64) {
    BASE.store(va as usize, Ordering::Release);
}

/// No limit on how long the UART may take.
const FOREVER: u64 = u64::MAX;

/// Sends an octet once the UART has room for it. False if it has none by
/// `until`, a time of the count: the octet isn't sent then.
fn put(base: usize, byte: u8, until: u64) -> bool {
    // SAFETY: `base` is a PL011 found in the device tree, mapped as device
    // memory: in the boot window until `rebase`, then in the device window.
    unsafe {
        while core::ptr::read_volatile((base + FR) as *const u32) & FR_TXFF != 0 {
            if until != FOREVER && crate::timer::now() >= until {
                return false;
            }
            core::hint::spin_loop();
        }
        core::ptr::write_volatile((base + DR) as *mut u32, byte as u32);
    }
    true
}

/// Writes text, turning `\n` into `\r\n`. Does nothing until [`init`]. It
/// waits for as long as the UART takes.
pub fn write(s: &str) {
    write_until(s, FOREVER);
}

/// [`write`], but the UART has until `until`, a time of the count, to take
/// the text. What it hasn't taken by then is dropped, so a UART that has
/// stopped sending can't hold up a take-down (`crate::power`).
pub fn write_until(s: &str, until: u64) {
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    for b in s.bytes() {
        if (b == b'\n' && !put(base, b'\r', until)) || !put(base, b, until) {
            return;
        }
    }
}

/// Whether the UART still has something to send: the machine's power mustn't
/// go before its last line has (`crate::power`). False until [`init`].
pub fn busy() -> bool {
    let base = BASE.load(Ordering::Acquire);
    // SAFETY: as for `put`; reading the flags changes nothing.
    base != 0 && unsafe { core::ptr::read_volatile((base + FR) as *const u32) } & FR_BUSY != 0
}

/// Reads the register at `offset` of the PL011 at `base`.
#[cfg(aspis_test_build)]
fn get(base: usize, offset: usize) -> u32 {
    // SAFETY: as for `put`; `offset` is one of the PL011's registers.
    unsafe { core::ptr::read_volatile((base + offset) as *const u32) }
}

/// Writes the register at `offset` of the PL011 at `base`.
#[cfg(aspis_test_build)]
fn set(base: usize, offset: usize, v: u32) {
    // SAFETY: as for `get`; the callers write the control registers, whose
    // effects stay in the UART.
    unsafe { core::ptr::write_volatile((base + offset) as *mut u32, v) }
}

/// Makes sure the UART receives, through its FIFO. The firmware leaves it
/// so on QEMU; elsewhere the line is reprogrammed as the PL011's manual
/// (Arm DDI 0183, UARTCR) says: only once it has sent what it holds, with
/// the UART disabled.
#[cfg(aspis_test_build)]
fn receiving(base: usize) {
    use input::*;
    let (cr, lcr) = (get(base, CR), get(base, LCR_H));
    if cr & (CR_UARTEN | CR_RXE) == CR_UARTEN | CR_RXE && lcr & LCR_H_FEN != 0 {
        return;
    }
    while get(base, FR) & FR_BUSY != 0 {
        core::hint::spin_loop();
    }
    set(base, CR, cr & !CR_UARTEN);
    set(base, LCR_H, lcr | LCR_H_FEN);
    set(base, CR, cr | CR_UARTEN | CR_TXE | CR_RXE);
}

/// Takes the octets the UART has received, at most `out.len()`, without
/// waiting: how many, and whether it lost any since the last read. One
/// received with a framing, parity or break error is dropped. `None` if
/// there is no UART. Under the kernel lock.
#[cfg(aspis_test_build)]
pub fn read(out: &mut [u8]) -> Option<(usize, bool)> {
    use input::*;
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    receiving(base);
    let (mut n, mut overrun) = (0, false);
    // At most as many reads as octets asked for, however many are dropped.
    for _ in 0..out.len() {
        if get(base, FR) & FR_RXFE != 0 {
            break;
        }
        let d = get(base, DR);
        overrun |= d & DR_OVERRUN != 0;
        if d & DR_BAD == 0 {
            out[n] = d as u8;
            n += 1;
        }
    }
    Some((n, overrun))
}

/// Puts `octets`, at most 16, a PL011's smallest FIFO, into the UART's
/// receive FIFO through its loopback, after emptying it, so a test needs no
/// one at the other end. Under the kernel lock, which keeps the console's
/// text out of the loop.
#[cfg(aspis_test_build)]
pub fn loop_back(octets: &[u8]) {
    use input::*;
    let base = BASE.load(Ordering::Acquire);
    assert!(
        base != 0 && octets.len() <= 16,
        "can't loop {octets:x?} back"
    );
    receiving(base);
    let sent = || {
        while get(base, FR) & FR_BUSY != 0 {
            core::hint::spin_loop();
        }
    };
    // What the console still sends isn't to come back.
    sent();
    for _ in 0..64 {
        if get(base, FR) & FR_RXFE != 0 {
            break;
        }
        get(base, DR);
    }
    let cr = get(base, CR);
    set(base, CR, cr | CR_LBE);
    for &b in octets {
        put(base, b, FOREVER);
    }
    sent();
    set(base, CR, cr);
}

/// Runs `f` with a PL011 in the real one's place that never sends anything:
/// its FIFO stays full, and it stays busy. Under the kernel lock, so nobody
/// else writes meanwhile. A write in `f` with no limit never ends. Returns
/// what `f` does, and whether the UART was given an octet.
#[cfg(aspis_test_build)]
pub fn with_stuck<R>(f: impl FnOnce() -> R) -> (R, bool) {
    use core::sync::atomic::AtomicU32;
    /// Its registers, up to the flags.
    static STUCK: [AtomicU32; FR / 4 + 1] = [const { AtomicU32::new(0) }; FR / 4 + 1];
    /// More than an octet, so any that is written shows.
    const NOTHING: u32 = 0x100;
    let [dr, .., fr] = &STUCK;
    dr.store(NOTHING, Ordering::Relaxed);
    fr.store(FR_TXFF | FR_BUSY, Ordering::Relaxed);
    let real = BASE.swap(STUCK.as_ptr() as usize, Ordering::AcqRel);
    let r = f();
    BASE.store(real, Ordering::Release);
    (r, dr.load(Ordering::Relaxed) != NOTHING)
}
