// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The panic region: 16 KiB of RAM at a fixed place that survives a reset,
//! where the panic path leaves its report for the next boot (ADR 0082, rule
//! 8; kernel specification, "The persistent panic region"). Its format, and
//! why a record is whole or not there, are `aspis_panic_record`'s.
//!
//! - **The stub** takes the pages before every other allocation, and neither
//!   clears nor reads them. Boot information record 13 says where they are.
//!   The kernel takes the first [`BYTES`] of the region, whatever larger size
//!   the record gives: what lies behind is for others.
//! - **The mapping** is normal non-cacheable, in the device window beside the
//!   framebuffer, and in no other place. So what is written is in RAM, and
//!   not in a cache that a reset empties.
//! - **The panic path** writes the message, then the backtrace ([`write`]).
//!   It takes no lock and allocates nothing, and the record's size bounds it.
//!   Once the other cores have stopped it says so again
//!   ([`Written::once_more`]), in case the root server was just clearing the
//!   last report.
//! - **At boot** the kernel says whether there is a whole report ([`log`]).
//!   It doesn't clear it: that is the root server's, once the log has all of
//!   the text (`aspis_boot::last_boot`). So one boot says it. A report that
//!   the log didn't take, or that came before the root server looked, is
//!   there for the next boot, up to a power cut or the next panic.
//! - **The root server** gets the region as a boot memory object
//!   (`crate::vm::boot`), readable and writable, since the first page is its
//!   own record's.
//!
//! In a boot without a region a panic is on the screen and the serial
//! console, as ever, and gone after a reset.

use aspis_panic_record::{self as record, Memory, Owner, Record, Refused, Writer};
use bootinfo::BootInfo;
use core::sync::atomic::{AtomicU64, Ordering};
use kmem::PAGE_SIZE;
use kmem::memmap::Classified;

/// What the kernel takes of the region.
pub const BYTES: u64 = record::REGION_BYTES as u64;
/// What it maps of it: in a test build also the 8 MiB behind, which nobody
/// else gets (`crate::testing::keeps`).
#[cfg(not(aspis_test_build))]
pub const MAPPED: u64 = BYTES;
#[cfg(aspis_test_build)]
pub const MAPPED: u64 = BYTES + crate::testing::keeps::BYTES;

/// Where the region is mapped, or 0. The panic path reads nothing else of
/// the kernel's memory management.
static VA: AtomicU64 = AtomicU64::new(0);

/// The address of the region that the boot information gives, if there is
/// one, or why the kernel doesn't take it. Nothing depends on the region, so
/// a bad one is no reason to stop.
pub fn given(info: &BootInfo<'_>, c: &Classified) -> Result<Option<u64>, &'static str> {
    let Some(r) = info.panic_region() else {
        return Ok(None);
    };
    if !r.address.is_multiple_of(PAGE_SIZE) {
        return Err("it isn't aligned to a page");
    }
    if r.size < MAPPED {
        return Err("it is too small");
    }
    // All of it, not only what the kernel takes.
    let end = r.address.checked_add(r.size);
    if !end.is_some_and(|e| c.panic_region.contains(r.address, e)) {
        return Err("the memory map doesn't set it apart");
    }
    Ok(Some(r.address))
}

/// Records where `mm::init` mapped the region.
pub fn mapped(va: u64) {
    VA.store(va, Ordering::Release);
}

/// The region, through its non-cacheable mapping.
struct Region(u64);

impl Region {
    fn get() -> Option<Region> {
        match VA.load(Ordering::Acquire) {
            0 => None,
            va => Some(Region(va)),
        }
    }

    /// The word at `at`, which must lie in the region.
    fn word(&self, at: usize) -> *mut u64 {
        assert!(at.is_multiple_of(8) && at < record::REGION_BYTES);
        (self.0 + at as u64) as *mut u64
    }
}

impl Memory for Region {
    fn load(&self, at: usize) -> u64 {
        // SAFETY: an aligned word of the region, which `mm::init` mapped
        // readable for the kernel's life. The root server may write it at
        // any time, so the read is volatile, and any value is good.
        u64::from_le(unsafe { self.word(at).read_volatile() })
    }

    fn store(&mut self, at: usize, word: u64) {
        // SAFETY: as in `load`, mapped writable. No reference to the region
        // exists anywhere.
        unsafe { self.word(at).write_volatile(word.to_le()) }
    }

    fn order(&mut self) {
        // SAFETY: a barrier. It waits until every store before it is in
        // memory, beyond any write buffer.
        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
    }
}

/// The last panic's report, if the region holds one that is whole.
pub fn found() -> Option<Result<Record, Refused>> {
    Region::get().map(|r| record::read(&r, Owner::Kernel))
}

/// Says in the boot log what the region holds.
pub fn log(at: Result<Option<u64>, &'static str>) {
    let at = match at {
        Ok(Some(at)) => at,
        Ok(None) => {
            crate::klog!(
                Notice,
                "boot",
                "no panic region: a panic's report won't survive a reset"
            );
            return;
        }
        Err(why) => {
            crate::klog!(
                Warning,
                "boot",
                "the panic region isn't used: {why}; a panic's report won't survive a reset"
            );
            return;
        }
    };
    match found() {
        Some(Ok(r)) => crate::klog!(
            Notice,
            "boot",
            "panic region at {at:#x}: an earlier boot's panic report, whole, {} bytes",
            r.len()
        ),
        Some(Err(why)) => crate::klog!(
            Info,
            "boot",
            "panic region at {at:#x}: no panic report ({why:?})"
        ),
        None => {}
    }
}

/// Writes a panic's report: `lines` calls its argument with each line after
/// the message. The message is whole on its own before the first of them, so
/// a fault in between leaves it. Runs in the panic path: no lock and no
/// allocation, and what doesn't fit the record is left out. `None` if there is
/// no region.
pub fn write(message: &str, lines: impl FnOnce(&mut dyn FnMut(&str))) -> Option<Written> {
    let region = Region::get()?;
    let mut w = Writer::begin(region, Owner::Kernel);
    w.line(&["KERNEL PANIC: ", message]);
    w.commit();
    lines(&mut |l| {
        w.line(&[l]);
    });
    w.commit();
    Some(Written(w))
}

/// A report that is in the region.
pub struct Written(Writer<Region>);

impl Written {
    /// Makes the record whole again if somebody has cleared it. For when the
    /// other cores have stopped: the root server, which takes the last boot's
    /// report away, may have run on one of them while this one was written.
    pub fn once_more(mut self) {
        self.0.commit();
    }
}

/// `test.panic=reset`, for `cargo xtask boot-test`'s rows `region`: the
/// panic path resets the machine, and the next boot shows what it found.
#[cfg(aspis_test_build)]
pub mod testing {
    use super::*;
    use core::sync::atomic::AtomicBool;
    use ksched::smp::psci::SYSTEM_RESET;

    /// `cargo xtask check-production` looks for these octets.
    #[used]
    static MARKER: [u8; 16] = *b"ASPIS-TEST-RESET";

    static RESETS: AtomicBool = AtomicBool::new(false);

    /// Whether this boot is to panic: not if an earlier one left its report,
    /// which the root server then logs and clears. With no region the panic
    /// comes and no reset, so the machine never does it for ever.
    pub fn asked() -> bool {
        let Some(region) = Region::get() else {
            return true;
        };
        let panics = record::read(&region, Owner::Kernel).is_err();
        RESETS.store(panics, Ordering::Relaxed);
        panics
    }

    /// Where the pages behind the kernel's are mapped, up to [`MAPPED`]
    /// (`crate::testing::keeps`).
    pub fn behind() -> Option<u64> {
        Region::get().map(|r| r.0 + BYTES)
    }

    /// The panic path's last step. It calls the firmware itself: the power
    /// call's take-down gives way to a panic (`crate::power`).
    pub fn reset_if_asked() {
        if !RESETS.load(Ordering::Relaxed) {
            return;
        }
        crate::uart::write("panic: resetting, as test.panic=reset asks\n");
        if let Some(p) = crate::smp::psci() {
            crate::smp::psci::call(p.conduit, SYSTEM_RESET, 0, 0, 0);
        }
        crate::uart::write("panic: the firmware didn't reset\n");
    }

    crate::kernel_test!(panic_region_keeps_a_report, {
        // What the panic path writes is what the next boot reads, through
        // the region's own mapping. The first page isn't the kernel's.
        let region = Region::get().expect("no panic region");
        let first = |r: &Region| -> u64 {
            (0..record::PAGE)
                .step_by(8)
                .fold(0, |sum, at| sum.rotate_left(1) ^ r.load(at))
        };
        let before = first(&region);
        let lines = ["kernel build 00", "  #0  +0x0001a2c4 kernel_main+0x44"];
        let written = write("only a test", |f| lines.iter().for_each(|l| f(l)));
        assert!(matches!(found(), Some(Ok(_))));
        // The root server clears what it takes for the last boot's report.
        record::clear(&mut Region::get().expect("mapped"), Owner::Kernel);
        assert_eq!(found(), Some(Err(Refused::Nothing)));
        written.expect("mapped").once_more();
        let report = found().expect("mapped").expect("whole");
        let want = ["KERNEL PANIC: only a test", lines[0], lines[1]];
        assert!(
            report
                .lines(&region)
                .zip(want)
                .all(|(l, w)| l.as_str() == w)
        );
        assert_eq!(report.lines(&region).count(), 3);
        // More than the record holds: it is cut, and whole.
        let _ = write("long", |f| (0..1000).for_each(|_| f("0123456789abcdef")));
        let report = found().expect("mapped").expect("whole");
        assert!(report.len() <= Owner::Kernel.capacity() && report.len() > 12_000);
        assert_eq!(first(&region), before);
        let mut region = region;
        record::clear(&mut region, Owner::Kernel);
        assert_eq!(found(), Some(Err(Refused::Nothing)));
    });
}
