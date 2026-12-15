// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Debugging support (ADR 0061; C70).
//!
//! - [`symbols`]: the panic symbol table the stub carries, checked at boot
//!   (ADR 0061, rule 2; kernel specification K68, "The panic symbol
//!   table").
//! - [`backtrace`]: what a panic prints after its message: the kernel's
//!   build ID and a backtrace, as offsets from the kernel's start, named
//!   with the table.
//! - [`hw`]: hardware debug state for EL0 threads, breakpoints,
//!   watchpoints and single steps (ADR 0061, rule 3; kernel specification
//!   K70).
//!
//! An address in the kernel's image prints as an offset from its start,
//! so `cargo xtask symbolize` adds the ELF file's base back, and that
//! address doesn't show where the image runs. Other values still print as
//! they are: a return address outside the image, such as the boot core's
//! physical return into the entry code before the scheduler starts, a
//! stack pointer, `x0`, a fault address in the direct map, and the
//! physical addresses some messages name. So a panic report still shows
//! where the kernel and its memory lie; hiding them is settled with C78,
//! which randomizes the base.

pub mod backtrace;
pub mod hw;
pub mod symbols;
#[cfg(aspis_test_build)]
mod tests;

use core::fmt;

unsafe extern "C" {
    // The image's bounds, from `link.ld`.
    static __kernel_start: u8;
    static __kernel_end: u8;
}

/// The kernel image's running addresses, `[start, end)`.
pub fn image() -> (u64, u64) {
    (
        (&raw const __kernel_start) as u64,
        (&raw const __kernel_end) as u64,
    )
}

/// `address`'s offset from the kernel's start, if it lies in the image.
/// The image is at most 32 MiB (`link.ld`), so every offset fits.
pub fn offset(address: u64) -> Option<u32> {
    let (start, end) = image();
    if (start..end).contains(&address) {
        u32::try_from(address - start).ok()
    } else {
        None
    }
}

/// An address as the kernel's reports print it: `+0x…`, an offset from the
/// kernel's start, when it lies in the image, else the address itself
/// (kernel specification, "The panic symbol table").
#[derive(Clone, Copy)]
pub struct Addr(pub u64);

impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match offset(self.0) {
            Some(o) => write!(f, "+{o:#010x}"),
            None => write!(f, "{:#x}", self.0),
        }
    }
}
