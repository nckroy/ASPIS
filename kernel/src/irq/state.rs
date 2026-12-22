// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The interrupt table (C13b; ADR 0055, rule 1; kernel specification,
//! "Interrupt handlers", "Boot memory" and K07): the per-interrupt state
//! the kernel takes from boot memory, as seL4 takes its interrupt state
//! table and its interrupt CNode at boot.
//!
//! [`reserve`] runs in `mm::seal`, before the boot allocator is sealed. It
//! reads the distributor's lines through the device window, which
//! `mm::init` has mapped; on a GICv3 turns off LPIs that firmware left
//! enabled at any redistributor (`super::quiesce_redists`); and, with an
//! ITS, quiesces and probes the ITS (`super::its::probe`), which says how many LPIs the kernel takes
//! (K37). It then takes one run of boot pages: the header, then an entry of
//! 128 bytes for every SPI below the lines and every LPI it took
//! (`kirq::handler` gives the entry's layout). Where it took LPIs, the
//! header holds the slots of the ITS's shared tables and two bitmaps
//! (`kirq::its::header`), and it takes the LPI property table and a
//! pending table for each core too ([`LpiTables`]). The entries follow the
//! header, aligned to their size since the header is whole pages. Every
//! byte starts zero: every entry free.
//!
//! The table is a boot object: it belongs to no job, no untyped capability
//! covers it, and it is never freed (ADR 0048, rule 2). A handler
//! capability names its entry. After the seal the table's place and
//! geometry are only read; the entries' words change under the kernel lock.

use super::arch::Mmio;
use crate::mm::BootCell;
use crate::mm::phys::{DirectMem, Window};
use core::sync::atomic::{AtomicBool, Ordering};
use kcap::SlotRef;
use kirq::MAX_CORES;
use kirq::handler::{self, ENTRY_SIZE, Entry, Table};
use kirq::intid::{Intid, LPI_BASE};
use kirq::lpi;
use kirq::regs::{self, gicd};
use kmem::PAGE_SIZE;

// The kernel's handler capability and `kirq`'s entry agree on its size and
// slots.
const _: () = assert!(1 << kcap::cap::HANDLER_BITS == ENTRY_SIZE);
const _: () = assert!(kcap::cap::HANDLER_SLOTS == handler::ENTRY_SLOTS);

/// Where the interrupt table lies, and what it holds.
#[derive(Clone, Copy, Debug)]
pub struct IrqTable {
    /// The header's pages, at least one: the slots of the ITS's shared
    /// tables and its bitmaps, where the kernel took LPIs
    /// (`kirq::its::header`).
    pub header_pages: u64,
    /// Entry 0's physical address.
    pub entries: u64,
    pub geometry: Table,
    /// The redistributors' LPI tables, where the kernel took LPIs.
    pub lpi: Option<LpiTables>,
}

/// The LPI tables the kernel takes at boot (C13b; K37; kernel
/// specification, "Boot memory"): the property table, a byte for each of
/// the 8192 LPIs, which every redistributor shares; and each core's
/// pending table, one page aligned to 64 KiB, of which the redistributor
/// reads 2 KiB. They are boot objects too.
#[derive(Clone, Copy, Debug)]
pub struct LpiTables {
    pub prop: u64,
    /// By core index; 0 past the core table.
    pub pend: [u64; MAX_CORES],
}

static RESERVED: AtomicBool = AtomicBool::new(false);
static TABLE: BootCell<Option<IrqTable>> = BootCell::new(None);

/// Takes the interrupt table from boot memory (module docs). Called once,
/// from `mm::seal`, before the seal and before `irq::init`; it doesn't log,
/// since the log isn't configured yet.
pub fn reserve() {
    assert!(
        !RESERVED.swap(true, Ordering::Relaxed),
        "irq::reserve runs twice"
    );
    let Some(layout) = crate::mm::gic_layout() else {
        // `mm::init` stops the boot first, without a GIC.
        panic!("no interrupt controller to take the interrupt table for");
    };
    let dist: Mmio = super::map(layout.dist, "distributor");
    let typer = dist.read32(gicd::TYPER);
    let lines = regs::lines(typer);
    let fdt = crate::mm::device_tree();
    // No redistributor still uses tables from before the kernel, in memory
    // the seal is about to hand out.
    if layout.kind == kirq::layout::GicKind::V3 {
        super::quiesce_redists(layout);
    }
    // An ITS the kernel can use gives the LPIs and the device table's
    // entries, which the header's bitmap covers.
    let probed = super::its::probe(layout, fdt.as_ref(), typer);
    let geometry = Table::new(lines, probed.map_or(0, |p| p.lpis));
    let header_pages = probed
        .map_or(0, |p| kirq::its::header::bytes(p.device_entries))
        .div_ceil(PAGE_SIZE)
        .max(1);
    let pages = header_pages + geometry.bytes().div_ceil(PAGE_SIZE);
    let header = crate::mm::boot_run(pages, PAGE_SIZE);
    super::its::set_header(header);
    let lpi = probed.map(|_| {
        let cores = fdt.as_ref().map_or(1, super::count_cores);
        // Every LPI disabled, at the kernel's priority, then each core's
        // pending table, zero. The redistributors may read them from memory
        // past the caches, so both are cleaned to the point of coherency.
        let prop = crate::mm::boot_run(lpi::PROPERTY_BYTES.div_ceil(PAGE_SIZE), PAGE_SIZE);
        let va = DirectMem.va(prop);
        // SAFETY: the run just taken, read-write in the direct map, which
        // nothing else uses yet; then a clean of the same range.
        unsafe {
            core::ptr::write_bytes(
                va as *mut u8,
                lpi::PROPERTY_DISABLED,
                lpi::PROPERTY_BYTES as usize,
            );
            crate::mm::arch::clean_invalidate(va, lpi::PROPERTY_BYTES);
        }
        let mut pend = [0; MAX_CORES];
        for p in pend.iter_mut().take(cores) {
            *p = crate::mm::boot_run(1, lpi::PENDING_ALIGN);
            // SAFETY: as above: a zeroed run of the direct map.
            unsafe { crate::mm::arch::clean_invalidate(DirectMem.va(*p), lpi::PENDING_BYTES) };
        }
        LpiTables { prop, pend }
    });
    // SAFETY: once, at boot, on one CPU, before anything reads it.
    unsafe {
        *TABLE.get_mut() = Some(IrqTable {
            header_pages,
            entries: header + header_pages * PAGE_SIZE,
            geometry,
            lpi,
        })
    };
}

/// The interrupt table, once [`reserve`] has run.
pub fn table() -> Option<&'static IrqTable> {
    // SAFETY: written only by `reserve`, at boot, before any other core
    // runs; every later reference is shared.
    unsafe { TABLE.get() }.as_ref()
}

impl IrqTable {
    /// The entry of interrupt `i`, as a physical address: `None` for an
    /// INTID the table doesn't hold.
    pub fn entry(&self, i: Intid) -> Option<u64> {
        self.geometry
            .index(i)
            .map(|k| self.entries + k * ENTRY_SIZE)
    }

    /// The interrupt whose entry is at `entry`. A handler capability names
    /// only an entry of this table, so any other address is a kernel bug.
    pub fn intid_of(&self, entry: u64) -> Intid {
        let k = entry.wrapping_sub(self.entries);
        let i = k
            .is_multiple_of(ENTRY_SIZE)
            .then(|| self.geometry.intid(k / ENTRY_SIZE))
            .flatten();
        match i {
            Some(i) => i,
            None => panic!("{entry:#x} isn't an entry of the interrupt table"),
        }
    }

    /// The bytes the table takes, its header included, for the boot log.
    pub fn bytes(&self) -> u64 {
        self.header_pages * PAGE_SIZE + self.geometry.bytes()
    }

    /// The direct-map address of LPI `i`'s property byte, where the kernel
    /// took LPIs and `i` is one of them.
    pub fn property(&self, i: Intid) -> Option<u64> {
        let t = self.lpi?;
        (i.0 >= LPI_BASE && i.0 - LPI_BASE < self.geometry.lpis)
            .then(|| DirectMem.va(t.prop + (i.0 - LPI_BASE) as u64))
    }
}

/// What an LPI's entry records beyond its state: its ITS device object's
/// physical address, its event ID and its device ID (`kirq::handler`'s
/// offsets 0x48 and 0x50).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LpiOf {
    pub device: u64,
    pub event: u32,
    pub devid: u32,
}

/// The LPI words of the entry at `entry`.
pub fn read_lpi(entry: u64) -> LpiOf {
    // SAFETY: as for `read`.
    let (d, w) = unsafe {
        (
            core::ptr::read_volatile(word(entry, handler::DEVICE_OFFSET)),
            core::ptr::read_volatile(word(entry, handler::EVENT_OFFSET)),
        )
    };
    LpiOf {
        device: d,
        event: w as u32,
        devid: (w >> 32) as u32,
    }
}

/// Writes the LPI words of the entry at `entry`; [`LpiOf::default`] clears
/// them, as a free entry's are.
pub fn write_lpi(entry: u64, l: LpiOf) {
    // SAFETY: as for `read`.
    unsafe {
        core::ptr::write_volatile(word(entry, handler::DEVICE_OFFSET), l.device);
        core::ptr::write_volatile(
            word(entry, handler::EVENT_OFFSET),
            l.event as u64 | (l.devid as u64) << 32,
        );
    }
}

/// The PCIe requester ID of the device that the GICv2m vector at `entry` was
/// made for.
pub fn read_requester(entry: u64) -> u32 {
    read_lpi(entry).devid
}

/// Writes the requester ID of the GICv2m vector at `entry`; 0 clears it, as
/// a free entry's is.
pub fn write_requester(entry: u64, requester: u32) {
    write_lpi(
        entry,
        LpiOf {
            devid: requester,
            ..LpiOf::default()
        },
    );
}

/// The word at `offset` in the entry at `entry`, through the direct map.
fn word(entry: u64, offset: u64) -> *mut u64 {
    DirectMem.va(entry + offset) as *mut u64
}

/// The state of the entry at `entry`. A word no state encodes is a corrupt
/// entry: a kernel bug.
pub fn read(entry: u64) -> Entry {
    // SAFETY: an entry of the interrupt table, boot memory in the direct
    // map, which only the kernel writes, under the kernel lock.
    let w = unsafe { core::ptr::read_volatile(word(entry, handler::STATE_OFFSET)) };
    match Entry::from_word(w) {
        Some(e) => e,
        None => panic!("interrupt table entry {entry:#x} is corrupt: {w:#x}"),
    }
}

/// Writes the state of the entry at `entry`.
pub fn write(entry: u64, e: Entry) {
    // SAFETY: as for `read`.
    unsafe { core::ptr::write_volatile(word(entry, handler::STATE_OFFSET), e.word()) };
}

/// Slot `i` of the entry at `entry`: 0 the park slot, 1 the eventcount's
/// copy ([`handler::EVENTCOUNT_SLOT`]).
pub fn slot(entry: u64, i: u64) -> SlotRef {
    kcap::cap::SlotArray::of_handler(entry).slot(i)
}

/// Whether the entry at `entry` is as the boot left it and a handler's
/// finish leaves it: both slots empty, and every word after them zero (test
/// builds).
#[cfg(aspis_test_build)]
pub fn is_clear(entry: u64) -> bool {
    (0..handler::ENTRY_SLOTS).all(|i| crate::cap::cap(slot(entry, i)).is_null())
        && (handler::STATE_OFFSET / 8..ENTRY_SIZE / 8).all(|k| {
            // SAFETY: as for `read`.
            unsafe { core::ptr::read_volatile(word(entry, 8 * k)) == 0 }
        })
}
