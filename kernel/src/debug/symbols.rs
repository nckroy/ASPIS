// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The panic symbol table (ADR 0061, rule 2; kernel specification K68,
//! "The panic symbol table").
//!
//! The stub copies the table from its `.ksyms` section into the kernel
//! image's allocation, right after the kernel's span, and describes it in
//! the boot information's kernel symbols record, with the kernel's build
//! ID (ADR 0041, rule 3). [`init`] checks the record and the table on the
//! boot core, once the direct map exists and before the other cores
//! start, and publishes them for the panic path:
//!
//! - the build ID, whenever the record reads;
//! - the table, only if its range lies inside a range the memory map types
//!   as the kernel image, which the kernel keeps whole and maps read-only
//!   in the direct map (ADR 0048, rule 4), if it passes
//!   `aspis_ksyms::Table::parse`'s full check, and if it carries the
//!   record's build ID.
//!
//! A failure logs a warning, and a panic then prints offsets alone. The
//! kernel never trusts the table: it reads it only through the checked
//! `Table`, whose lookups never fail on it.
//!
//! The panic path reads both without a lock, from any core: each is
//! written once, before the flag that publishes it.

use aspis_ksyms::Table;
use bootinfo::{BootInfo, KernelSymbols, MemoryType};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

/// A value written once at boot and read afterwards without a lock.
struct Published<T> {
    ready: AtomicBool,
    value: UnsafeCell<Option<T>>,
}

// SAFETY: the value is written once, by `set`, before `ready` is set with
// Release; readers read it only after seeing `ready` with Acquire, and it
// never changes again.
unsafe impl<T: Sync> Sync for Published<T> {}

impl<T: Copy> Published<T> {
    const fn new() -> Self {
        Self {
            ready: AtomicBool::new(false),
            value: UnsafeCell::new(None),
        }
    }

    /// Publishes `v`, once.
    ///
    /// # Safety
    ///
    /// Only the boot core calls it, at boot, before the other cores start.
    unsafe fn set(&self, v: T) {
        if self.ready.load(Ordering::Relaxed) {
            return;
        }
        // SAFETY: no reader reads the value before `ready` is set, and no
        // other writer runs (the caller's promise).
        unsafe { *self.value.get() = Some(v) };
        self.ready.store(true, Ordering::Release);
    }

    fn get(&self) -> Option<T> {
        if !self.ready.load(Ordering::Acquire) {
            return None;
        }
        // SAFETY: published: written once, before `ready`, and never again.
        unsafe { *self.value.get() }
    }
}

// The record's bound on the table's size is the format's.
const _: () = assert!(KernelSymbols::MAX_SIZE == aspis_ksyms::MAX_SIZE as u64);

static BUILD_ID: Published<[u8; aspis_ksyms::BUILD_ID_LEN]> = Published::new();
static TABLE: Published<Table<'static>> = Published::new();

/// The kernel's build ID, the SHA3-256 digest of `kernel.elf`, if the stub
/// gave one.
pub fn build_id() -> Option<[u8; aspis_ksyms::BUILD_ID_LEN]> {
    BUILD_ID.get()
}

/// The checked panic symbol table, if the stub carried a good one.
pub fn table() -> Option<Table<'static>> {
    TABLE.get()
}

/// Why [`init`] didn't take the table.
#[derive(Debug)]
enum Refused {
    /// Its size is under a header or over the record's bound.
    Size,
    /// It doesn't start on a page.
    Alignment,
    /// It doesn't lie in one range the memory map types as the kernel
    /// image.
    NotKernelImage,
    /// The direct map doesn't cover it.
    NotDirectMapped,
    /// `Table::parse` refused it, for this reason. Read only through
    /// `Debug`, in the warning.
    Malformed(#[allow(dead_code)] aspis_ksyms::Error),
    /// Its text end lies past the kernel image.
    TextEnd,
    /// It carries another build ID than the record.
    OtherBuild,
}

/// Checks the kernel symbols record and the table, and publishes them
/// (module docs). On the boot core, after `mm::init`, before the other
/// cores start.
pub fn init(info: &BootInfo<'_>) {
    let record = match info.kernel_symbols() {
        None => {
            crate::klog!(
                Notice,
                "boot",
                "no kernel symbols record: a panic prints its frames as offsets alone"
            );
            return;
        }
        Some(Err(e)) => {
            crate::klog!(
                Warning,
                "boot",
                "the kernel symbols record is malformed ({e:?}): a panic prints its frames as offsets alone"
            );
            return;
        }
        Some(Ok(r)) => r,
    };
    // SAFETY: the boot core, at boot, before the other cores start.
    unsafe { BUILD_ID.set(record.id) };
    match check(info, &record) {
        Ok(t) => {
            // SAFETY: as above.
            unsafe { TABLE.set(t) };
            crate::klog!(
                Info,
                "boot",
                "panic symbol table: {} symbols, {} KiB",
                t.len(),
                record.size.div_ceil(1024)
            );
        }
        Err(why) => crate::klog!(
            Warning,
            "boot",
            "the panic symbol table is refused ({why:?}): a panic prints its frames as offsets alone"
        ),
    }
}

/// The table the record describes, checked (module docs).
fn check(info: &BootInfo<'_>, r: &KernelSymbols) -> Result<Table<'static>, Refused> {
    if r.size < aspis_ksyms::HEADER_SIZE as u64 || r.size > KernelSymbols::MAX_SIZE {
        return Err(Refused::Size);
    }
    if !r.phys.is_multiple_of(kmem::PAGE_SIZE) {
        return Err(Refused::Alignment);
    }
    let end = r.phys.checked_add(r.size).ok_or(Refused::Size)?;
    let in_image = info.memory_map().iter().any(|m| {
        m.memory_type() == Some(MemoryType::KernelImage)
            && m.base <= r.phys
            && m.end().is_some_and(|e| end <= e)
    });
    if !in_image {
        return Err(Refused::NotKernelImage);
    }
    if !crate::mm::direct_map_covers(r.phys, r.size, false) {
        return Err(Refused::NotDirectMapped);
    }
    let va = kmem::layout::direct_va(r.phys).ok_or(Refused::NotDirectMapped)?;
    // SAFETY: the direct map covers `[phys, phys + size)`, read-only: the
    // memory map keeps the kernel image's range whole for the kernel's
    // life, and nothing writes it.
    let bytes = unsafe { core::slice::from_raw_parts(va as *const u8, r.size as usize) };
    let table = Table::parse(bytes).map_err(Refused::Malformed)?;
    let (start, image_end) = super::image();
    if u64::from(table.header().text_end) > image_end - start {
        return Err(Refused::TextEnd);
    }
    if table.build_id() != &r.id {
        return Err(Refused::OtherBuild);
    }
    Ok(table)
}

#[cfg(aspis_test_build)]
mod tests {
    use super::*;
    use crate::debug::{Addr, backtrace, offset};
    use core::fmt::Write as _;

    // The stub carried the table, and the kernel took it: `kernel_main`'s
    // offset names `kernel_main`, and the table carries the record's build
    // ID (K68), which is the one `cargo xtask build` wrote for this kernel:
    // `cargo xtask test` passes it as `test.build-id`.
    crate::kernel_test!(the_panic_symbol_table_names_kernel_main, {
        let t = table().expect("the stub's panic symbol table, checked at boot");
        let id = build_id().expect("the kernel symbols record's build ID");
        assert_eq!(t.build_id(), &id);
        if let Some(text) = crate::testing::build_id() {
            let mut hex = crate::log::Line::new();
            for b in id {
                let _ = write!(hex, "{b:02x}");
            }
            assert_eq!(
                hex.as_str(),
                text,
                "the record's build ID isn't the build's"
            );
        } else {
            crate::uart::write("  (no test.build-id: the build's own ID isn't compared)\n");
        }
        let main = crate::kernel_main as *const () as u64;
        let found = t.lookup(offset(main).unwrap()).unwrap();
        assert_eq!((found.entry.name, found.delta), ("kernel_main", 0));
        let mut line = crate::log::Line::new();
        let _ = write!(line, "{}", Addr(main));
        assert!(line.as_str().starts_with("+0x"), "{}", line.as_str());
        let mut line = crate::log::Line::new();
        let _ = write!(line, "{}", Addr(0x4000_0000));
        assert_eq!(line.as_str(), "0x40000000");
    });

    // A walk from here finds this test's callers in the kernel's text, on
    // this core's stack, and the report's lines hold none of the strings
    // the test harness matches. The boot core's walk ends at `kernel_main`'s
    // caller, the entry code, which calls it before the kernel's own
    // mapping exists, so that last return address is physical and lies
    // outside the image; every other frame lies inside.
    crate::kernel_test!(a_backtrace_walks_this_cores_stack, {
        let fp: u64;
        // SAFETY: reads the frame pointer.
        unsafe {
            core::arch::asm!("mov {}, x29", out(reg) fp, options(nomem, nostack, preserves_flags))
        };
        let report = backtrace::collect(fp, 0);
        let frames = report.frames();
        assert!(frames.len() >= 2, "{} frames", frames.len());
        let main = crate::kernel_main as *const () as u64;
        let mut reached_main = false;
        for &ret in frames {
            if reached_main {
                // Only the entry code's address follows `kernel_main`.
                assert!(offset(ret).is_none(), "{ret:#x} follows kernel_main");
                continue;
            }
            let off = offset(ret).unwrap_or_else(|| panic!("{ret:#x} lies outside the image"));
            let t = table().expect("the stub's panic symbol table");
            if t.lookup(off)
                .is_some_and(|f| f.entry.offset == offset(main).unwrap())
            {
                reached_main = true;
            }
        }
        assert!(reached_main, "the walk never reached kernel_main");
        let mut lines = 0;
        report.lines(|l| {
            lines += 1;
            assert!(!l.contains("FAILED") && !l.contains("KERNEL PANIC"), "{l}");
        });
        assert_eq!(lines, 2 + report.frames().len());
    });
}
