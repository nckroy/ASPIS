// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's memory management (ADR 0048; kernel specification, "Boot
//! memory", "Untyped memory and kernel records" and "Address-space
//! layout").
//!
//! At boot, [`init`] divides the memory map, builds the kernel's own tables
//! with pages from the boot allocator, which it reaches through the boot
//! window, switches to them, and retires the bootstrap tables. Later chunks
//! make their boot objects, with pages from [`boot_page`]. Then [`seal`]
//! takes the boot CNodes' pages, seals the boot allocator, and gives the
//! rest of RAM, and the device memory, to the boot capability space as
//! untyped capabilities ([`crate::cap::boot`]), but for one RAM piece it
//! gives the root job's store when there is a root server, whose objects,
//! mappings and startup block it then builds ([`crate::root`], C17b). From
//! then on the kernel never allocates memory that no job supplied (ADR
//! 0048, rule 1): user address spaces, their tables and their frames are
//! retyped from untyped memory through capabilities ([`crate::cap`],
//! [`space`]), and the kernel reaches user memory only by a software walk
//! ([`user`]).
//!
//! The pure parts are in the `kmem` and `kcap` crates, which are tested on
//! the host.
//!
//! The kernel lock guards the statics here (C12), with exceptions masked.
//! Before the other cores start, only the boot core runs.

pub(crate) mod arch;
pub(crate) mod boot_objects;
pub mod boot_window;
pub mod devices;
mod kernel_map;
pub(crate) mod phys;
// C12 to C16 build on these: until their system calls exist, only the
// capability layer and the in-QEMU tests use them.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub(crate) mod space;
#[cfg(aspis_test_build)]
pub mod tests;
pub(crate) mod untyped;
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub(crate) mod user;

use boot_window::BootWindow;
use bootinfo::{BootInfo, MemoryMap, MemoryType};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use devices::KernelDevices;
pub use devices::{FindError, physical_reg};
use kernel_map::DeviceWindow;
use kirq::layout::GicLayout;
use kmem::boot_alloc::{AllocError, BootAlloc};
use kmem::desc::{Half, MemType};
use kmem::layout;
use kmem::memmap::{Classified, Region, RegionKind};
use kmem::table::{FrameSource, MapError, Tables};
use kmem::{BLOCK_2M, PAGE_SIZE};

/// A static the kernel writes during boot and reads afterwards.
///
/// The kernel lock guards these (C12; `crate::smp::lock`): every access
/// after boot is on a path that holds it, with exceptions masked, and only
/// the panic path, which never touches them, runs without it. Before the
/// other cores start, only the boot core runs.
pub struct BootCell<T>(UnsafeCell<T>);

// SAFETY: see the type's comment: no two CPUs, and no reentry.
unsafe impl<T: Send> Sync for BootCell<T> {}

impl<T> BootCell<T> {
    pub const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }

    /// The contents, to change.
    ///
    /// # Safety
    ///
    /// No other reference to the contents may be live while this one is.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn get_mut(&self) -> &mut T {
        // SAFETY: as the caller promises.
        unsafe { &mut *self.0.get() }
    }

    /// The contents, to read.
    ///
    /// # Safety
    ///
    /// No mutable reference to the contents may be live while this one is.
    pub unsafe fn get(&self) -> &T {
        // SAFETY: as the caller promises.
        unsafe { &*self.0.get() }
    }
}

/// Where the boot information, the device tree and the framebuffer are once
/// the boot window is gone: their direct-map and device-window addresses.
#[derive(Clone, Copy, Debug)]
pub struct Moved {
    pub boot_info: u64,
    pub device_tree: Option<u64>,
    pub framebuffer: Option<u64>,
    /// The panic region's physical address, or why the kernel doesn't take
    /// the one it was given (C73; `crate::panic_region`).
    pub panic_region: Result<Option<u64>, &'static str>,
}

/// What boot memory came to, for the boot log.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// Bytes of RAM untyped memory, in `ram_pieces` pieces.
    pub untyped_bytes: u64,
    pub ram_pieces: usize,
    pub device_pieces: usize,
    /// Untyped capabilities in the boot capability space: one for each
    /// piece, RAM and device, but the store's and the dropped ones.
    pub untyped_caps: usize,
    /// RAM pieces given to the root job's store at boot, 0 or 1 (C17b):
    /// counted in `ram_pieces` and `untyped_bytes`, never in
    /// `untyped_caps`.
    pub store_boot_pieces: usize,
    /// Pieces beyond the boot capability space's capacity, unused, and
    /// their bytes.
    pub dropped_pieces: usize,
    pub dropped_bytes: u64,
    /// Memory ranges past the most the root server's startup block lists
    /// (C19a; K91): it can't find the addresses of the pieces in them.
    pub ranges_left_out: usize,
    /// Bytes the boot allocator handed out: the kernel's page tables, and
    /// the boot CNodes.
    pub boot_pages_bytes: u64,
    /// Bytes the direct map covers.
    pub direct_map_bytes: u64,
    /// Usable RAM beyond the direct map's reach, unused.
    pub above_direct_limit: u64,
    pub asid_bits: u8,
    pub pan: bool,
}

#[cfg_attr(not(aspis_test_build), allow(dead_code))]
struct State {
    /// The physical address of the kernel's level-0 table (`TTBR1_EL1`).
    root: u64,
    /// The boot information's direct-map address.
    boot_info: u64,
    /// The UART's physical and device-window addresses.
    uart: Option<(u64, u64)>,
    /// The framebuffer's physical address, size and device-window address.
    framebuffer: Option<(u64, u64, u64)>,
    /// The panic region's physical and device-window addresses (C73).
    panic_region: Option<(u64, u64)>,
    /// The interrupt controller's mapped frames: physical address, size
    /// and device-window address, in [`GicLayout::mapped`]'s order.
    gic: [(u64, u64, u64); GIC_MAPPED],
    gic_len: usize,
    /// The enabled SMMUs' registers, likewise (C20a).
    smmu: [(u64, u64, u64); devices::MAX_SMMUS],
    smmu_len: usize,
    report: Report,
}

/// The most interrupt-controller frames mapped: the distributor, the CPU
/// interface or every redistributor region, and the MSI frames.
const GIC_MAPPED: usize = kirq::layout::MAX_MAPPED;

/// Set once [`init`] and [`seal`] have begun: each runs once.
static INIT_DONE: AtomicBool = AtomicBool::new(false);
static SEALED: AtomicBool = AtomicBool::new(false);

static CLASSIFIED: BootCell<Classified> = BootCell::new(Classified::new());
static BOOT_ALLOC: BootCell<BootAlloc> = BootCell::new(BootAlloc::new());
static DEVICES: BootCell<KernelDevices> = BootCell::new(KernelDevices::new());
static STATE: BootCell<State> = BootCell::new(State {
    root: 0,
    boot_info: 0,
    uart: None,
    framebuffer: None,
    panic_region: None,
    gic: [(0, 0, 0); GIC_MAPPED],
    gic_len: 0,
    smmu: [(0, 0, 0); devices::MAX_SMMUS],
    smmu_len: 0,
    report: Report {
        untyped_bytes: 0,
        ram_pieces: 0,
        device_pieces: 0,
        untyped_caps: 0,
        store_boot_pieces: 0,
        dropped_pieces: 0,
        dropped_bytes: 0,
        ranges_left_out: 0,
        boot_pages_bytes: 0,
        direct_map_bytes: 0,
        above_direct_limit: 0,
        asid_bits: 0,
        pan: false,
    },
});

/// The memory map, as one pass of [`Classified::classify`] reads it. The
/// boot information's iterator can't be cloned, so this one walks the map
/// by index; the map holds at most a few hundred ranges.
#[derive(Clone, Copy)]
struct Regions<'a> {
    map: MemoryMap<'a>,
    at: usize,
}

impl Iterator for Regions<'_> {
    type Item = Region;

    fn next(&mut self) -> Option<Region> {
        let r = self.map.iter().nth(self.at)?;
        self.at += 1;
        let kind = match r.memory_type() {
            Some(MemoryType::Usable) => RegionKind::Usable,
            Some(MemoryType::KernelImage) => RegionKind::KernelImage,
            Some(MemoryType::InitialImage) => RegionKind::InitialImage,
            Some(MemoryType::BootInformation) => RegionKind::BootInformation,
            Some(MemoryType::Framebuffer) => RegionKind::Framebuffer,
            Some(MemoryType::Seed) => RegionKind::Seed,
            Some(MemoryType::PanicRegion) => RegionKind::PanicRegion,
            Some(MemoryType::BootKeys) => RegionKind::BootKeys,
            Some(MemoryType::Mmio) => RegionKind::Mmio,
            // The root server's image (K80): the stub's copy, which the
            // root server's image object owns (C17b; `crate::root`):
            // kept writable, never given out.
            Some(MemoryType::RootServerImage) => RegionKind::RootServerImage,
            // Firmware-reserved, ACPI, unusable, and any type the kernel
            // doesn't know: never mapped, never given out.
            Some(
                MemoryType::FirmwareReserved
                | MemoryType::AcpiReclaimable
                | MemoryType::AcpiNonVolatile
                | MemoryType::Unusable,
            )
            | None => RegionKind::Excluded,
        };
        Some(Region {
            base: r.base,
            pages: r.pages,
            kind,
        })
    }
}

/// Pages for the kernel's own tables, from the boot allocator, mapped in
/// the boot window and zeroed there. After the switch, later chunks reach
/// the pages they take through the direct map instead.
struct BootFrames<'a> {
    alloc: &'a mut BootAlloc,
}

impl FrameSource for BootFrames<'_> {
    fn table(&mut self) -> Option<u64> {
        // Any usable page: the boot window reaches every one, and the
        // direct map reaches it after the switch, since `classify` leaves
        // RAM beyond the direct map out of usable memory.
        let pa = match self.alloc.alloc(None) {
            Ok(pa) => pa,
            Err(AllocError::Exhausted) => return None,
            Err(AllocError::Full) => panic!("the boot allocator's taken set is full"),
            // ADR 0048, rule 1: after boot, the kernel never allocates
            // memory that no job supplied.
            Err(AllocError::Sealed) => panic!("the boot allocator is sealed"),
        };
        let va = boot_window::map_table(pa);
        // SAFETY: a page of usable RAM the boot allocator just handed out,
        // which nothing uses, mapped read-write as normal memory in the boot
        // window.
        unsafe { arch::zero(va, PAGE_SIZE) };
        // The zeroes reach the walkers before the table is linked.
        arch::dsb_ishst();
        Some(pa)
    }
}

fn map_failed(what: &str, e: MapError) -> ! {
    panic!("can't map {what} in the kernel's tables: {e:?}")
}

/// Divides the memory map, builds the kernel's own tables, switches to
/// them and retires the bootstrap identity map (kernel specification,
/// "Address-space layout", "Bootstrap tables and the switch"). Returns the
/// new addresses of what the kernel still reads.
///
/// `info` is the boot information, at `info_range` in physical memory,
/// read through the boot window, and `fdt` the device tree. Neither may be
/// used after this returns: the boot window is gone.
///
/// It doesn't log, because the log ring is configured later. A failure
/// panics through the UART, which works throughout.
pub fn init(info_range: (u64, u64), info: &BootInfo<'_>, fdt: Option<&fdt::Fdt<'_>>) -> Moved {
    // A second run would hand the pages of the live tables out again.
    assert!(
        !INIT_DONE.swap(true, Ordering::Relaxed),
        "mm::init runs twice"
    );
    let pan = arch::has_pan();
    let asid_bits = arch::asid_bits();
    space::init(asid_bits);
    let pa_bits = layout::pa_bits((arch::id_aa64mmfr0() & 0xf) as u8);

    // SAFETY: `init` runs once, as the guard above checks, at boot, before
    // anything reads these, and holds the only references to them until it
    // returns.
    let (devices, c, alloc, state) = unsafe {
        (
            DEVICES.get_mut(),
            CLASSIFIED.get_mut(),
            BOOT_ALLOC.get_mut(),
            STATE.get_mut(),
        )
    };

    // 1. Classify the memory map (ADR 0048, rule 1). The kernel must know
    // every frame of its own devices before it gives any device memory out.
    if let Err(e) = devices.find(fdt) {
        panic!("{e}");
    }
    let regions = Regions {
        map: info.memory_map(),
        at: 0,
    };
    if c.classify(regions, devices.all(), pa_bits).is_err() {
        panic!("the memory map has more ranges than the kernel's tables hold");
    }

    // The image: where the stub put it. The trampoline runs at its physical
    // address, through the bootstrap identity map of the image's text.
    let k = info.kernel_placement();
    assert!(
        k.virtual_base == phys::kernel_start()
            && k.physical_base.is_multiple_of(BLOCK_2M)
            && k.size <= layout::KERNEL_MAX_SIZE,
        "the kernel isn't where the bootstrap tables expect it: {:#x} at {:#x}",
        k.virtual_base,
        k.physical_base
    );
    assert!(
        c.kept.contains(k.physical_base, k.physical_base + k.size),
        "the memory map doesn't keep the kernel's image"
    );
    phys::set_kernel_phys(k.physical_base);

    // The panic region (C73): the first of it, for the panic records. All of
    // it stays out of usable memory, used or not.
    let panic_region = crate::panic_region::given(info, c);
    let panic_at = panic_region.ok().flatten();

    boot_objects::record(info, info_range, panic_at, c);

    // 2. Build the tables, with pages from the boot allocator, written
    // through the boot window. Every page is zeroed before it is linked.
    if alloc.start(&c.usable).is_err() {
        panic!("the boot allocator can't hold the usable ranges");
    }
    let mut src = BootFrames { alloc };
    let Some(root) = src.table() else {
        panic!("no usable RAM for the kernel's tables");
    };
    let t = Tables::new(&BootWindow, root, Half::Kernel);
    kernel_map::map_image(&t, &mut src, phys::kernel_pa)
        .unwrap_or_else(|e| map_failed("the image", e));
    kernel_map::map_direct(&t, &mut src, c).unwrap_or_else(|e| map_failed("the direct map", e));
    let mut window = DeviceWindow::new();
    let uart = devices.uart.map(|r| {
        let va = window
            .map(&t, &mut src, r, MemType::Device)
            .unwrap_or_else(|e| map_failed("the UART", e));
        (r.0, va)
    });
    // The framebuffer is normal non-cacheable memory, so scan-out needs no
    // cache maintenance.
    let fb = info.framebuffer();
    crate::framebuffer::note(fb);
    let fb_va = fb.map(|f| {
        window
            .map(&t, &mut src, (f.base, f.size), MemType::NonCacheable)
            .unwrap_or_else(|e| map_failed("the framebuffer", e))
    });
    // The panic region, non-cacheable too, so that a reset, which empties
    // the caches, loses nothing of it (C73).
    let panic_va = panic_at.map(|pa| {
        let r = (pa, crate::panic_region::MAPPED);
        window
            .map(&t, &mut src, r, MemType::NonCacheable)
            .unwrap_or_else(|e| map_failed("the panic region", e))
    });
    // The interrupt controller's frames the driver uses, as device memory
    // (C13a; kernel specification, "The kernel's interrupt controller").
    // Its other frames stay unmapped, and all of them stay out of device
    // untyped memory.
    let mut gic = [(0, 0, 0); GIC_MAPPED];
    let mut gic_len = 0;
    if let Some(layout) = &devices.layout {
        for f in layout.mapped() {
            let va = window
                .map(&t, &mut src, (f.base, f.size), MemType::Device)
                .unwrap_or_else(|e| map_failed("the interrupt controller", e));
            gic[gic_len] = (f.base, f.size, va);
            gic_len += 1;
        }
    }
    // Every enabled SMMU's registers, so that `seal` can turn it off before
    // it hands any memory out (C20a; ADR 0075, rule 2).
    let mut smmu = [(0, 0, 0); devices::MAX_SMMUS];
    let mut smmu_len = 0;
    for (at, s) in smmu.iter_mut().zip(devices.smmus()) {
        let size = aspis_ksmmu::regs::FRAME_BYTES;
        let va = window
            .map(&t, &mut src, (s.base, size), MemType::Device)
            .unwrap_or_else(|e| map_failed("an SMMU", e));
        *at = (s.base, size, va);
        smmu_len += 1;
    }

    // Each core's slot in the per-core window (C12): its entry stack, its
    // scheduler data, its start record and its emergency stack, for every
    // core the device tree
    // names; and the four tables of the identity map a secondary core turns
    // its MMU on through (`crate::smp::start`). Counted before the seal,
    // since the boot allocator gives nothing after it.
    let cores = fdt.map_or(1, crate::irq::count_cores);
    crate::sched::percore::map_slots(cores, |va| {
        let Some(pa) = src.table() else {
            panic!("no usable RAM left for the per-core window")
        };
        kernel_map::map_page_rw(&t, &mut src, va, pa)
            .unwrap_or_else(|e| map_failed("the per-core window", e));
        pa
    });
    crate::smp::start::take_identity_pages(|| {
        src.table()
            .unwrap_or_else(|| panic!("no usable RAM left for the secondary cores' identity map"))
    });

    // The new addresses of what the kernel still reads, found while the
    // boot window still maps the boot information.
    let direct = |pa: u64| {
        layout::direct_va(pa).unwrap_or_else(|| panic!("{pa:#x} is beyond the direct map"))
    };
    let moved = Moved {
        boot_info: direct(info_range.0),
        device_tree: info.device_tree().map(|(pa, _)| direct(pa)),
        framebuffer: fb_va,
        panic_region,
    };

    // 3 and 4. Replace TTBR1 from the identity map. The trampoline's DSB
    // makes every table write visible to the walker first.
    let empty = phys::kernel_pa(crate::entry::zero_table());
    // SAFETY: the identity map is live and maps the trampoline, in the
    // image's text, as executable normal memory. The new tables map the
    // image at the same addresses, and exceptions are masked.
    unsafe { arch::replace_ttbr1(phys::kernel_pa(arch::trampoline()), root, empty) };

    // 5. The boot window went with the bootstrap tables: move the console
    // to the device window at once, before anything can print.
    boot_window::close();
    crate::uart::rebase(uart.map_or(0, |(_, va)| va));

    // 6. Retire the identity map, and set WXN and PAN.
    // SAFETY: the kernel now runs, and reaches everything it uses, through
    // TTBR1. `info` and `fdt`, in the boot window, aren't used again.
    unsafe { arch::retire_identity(empty, asid_bits == 16, pan) };

    // The framebuffer's cacheability changed: the firmware had it
    // write-back. Clean and invalidate it, so no dirty line can
    // later overwrite pixels (kernel specification, "Memory types").
    if let (Some(f), Some(va)) = (fb, fb_va) {
        // SAFETY: the device window maps the whole framebuffer.
        unsafe { arch::clean_invalidate(va, f.size) };
    }
    // The panic region's too: the firmware mapped it write-back, and may
    // hold lines of it, though it never wrote there. Then it is the panic
    // path's.
    if let Some(va) = panic_va {
        // SAFETY: the device window maps all of `MAPPED`.
        unsafe { arch::clean_invalidate(va, crate::panic_region::MAPPED) };
        crate::panic_region::mapped(va);
    }

    *state = State {
        root,
        boot_info: moved.boot_info,
        uart,
        framebuffer: fb.zip(fb_va).map(|(f, va)| (f.base, f.size, va)),
        panic_region: panic_at.zip(panic_va),
        gic,
        gic_len,
        smmu,
        smmu_len,
        report: Report {
            direct_map_bytes: c.direct_map_rw().map(|(s, e)| e - s).sum::<u64>()
                + c.direct_map_ro().map(|(s, e)| e - s).sum::<u64>(),
            above_direct_limit: c.above_direct_limit,
            asid_bits,
            pan,
            ..Report::default()
        },
    };
    moved
}

/// Takes a zeroed page of usable RAM from the boot allocator, after the
/// switch to the kernel's own tables and before the seal, for a boot
/// object: the boot CNodes and the scheduler's boot objects, and later
/// chunks' boot objects; a larger one takes a run ([`boot_run`]) (kernel
/// specification, "Boot memory"). Other cores' pages come from [`init`]. Boot
/// objects belong to no job and are never destroyed (ADR 0048, rule 2), so
/// the page never comes back.
///
/// Before the seal only: after it the boot allocator panics, since the
/// kernel then never allocates memory that no job supplied (ADR 0048,
/// rule 1).
pub fn boot_page() -> u64 {
    assert!(
        INIT_DONE.load(Ordering::Relaxed),
        "mm::boot_page runs before mm::init"
    );
    // SAFETY: during boot, on one CPU; the reference lives only for this
    // call, and no other reference to the allocator is live.
    let alloc = unsafe { BOOT_ALLOC.get_mut() };
    let pa = match alloc.alloc(None) {
        Ok(pa) => pa,
        Err(AllocError::Exhausted) => panic!("no usable RAM left for the boot objects"),
        Err(AllocError::Full) => panic!("the boot allocator's taken set is full"),
        Err(AllocError::Sealed) => panic!("the boot allocator is sealed"),
    };
    let Some(va) = layout::direct_va(pa) else {
        // `classify` leaves RAM beyond the direct map out of usable memory.
        panic!("boot page {pa:#x} is beyond the direct map");
    };
    // SAFETY: a page of usable RAM the boot allocator just handed out, which
    // nothing uses, mapped read-write as normal memory in the direct map.
    unsafe { arch::zero(va, PAGE_SIZE) };
    // The zeroes are visible before the page is used.
    arch::dsb_ishst();
    pa
}

/// Takes a zeroed run of `pages` pages of usable RAM, its base aligned to
/// `align`, from the boot allocator, after the switch and before the seal,
/// for a boot object larger than a page: the interrupt table, and the LPI
/// tables (C13b; kernel specification, "Boot memory"). As [`boot_page`],
/// the run never comes back.
pub fn boot_run(pages: u64, align: u64) -> u64 {
    assert!(
        INIT_DONE.load(Ordering::Relaxed),
        "mm::boot_run runs before mm::init"
    );
    // SAFETY: during boot, on one CPU; the reference lives only for this
    // call, and no other reference to the allocator is live.
    let alloc = unsafe { BOOT_ALLOC.get_mut() };
    let pa = match alloc.alloc_run(pages, align) {
        Ok(pa) => pa,
        Err(AllocError::Exhausted) => {
            panic!("no run of {pages} usable pages, aligned to {align:#x}, for a boot object")
        }
        Err(AllocError::Full) => panic!(
            "every run of {pages} usable pages, aligned to {align:#x}, would split the boot allocator's free set past its {} ranges, or its taken set past {}",
            kmem::memmap::CLASS_RANGES,
            kmem::boot_alloc::TAKEN_RANGES
        ),
        Err(AllocError::Sealed) => panic!("the boot allocator is sealed"),
    };
    let len = pages * PAGE_SIZE;
    let Some(va) = layout::direct_va(pa).filter(|_| layout::direct_va(pa + len - 1).is_some())
    else {
        // `classify` leaves RAM beyond the direct map out of usable memory.
        panic!("boot run {pa:#x} is beyond the direct map");
    };
    // SAFETY: a run of usable RAM the boot allocator just handed out, which
    // nothing uses, mapped read-write as normal memory in the direct map.
    unsafe { arch::zero(va, len) };
    // The zeroes are visible before the run is used.
    arch::dsb_ishst();
    pa
}

/// Builds the boot capability space and seals the boot allocator (ADR 0048,
/// rule 1; kernel specification, "What the root server receives"):
///
/// 1. takes the boot CNodes' pages, with [`boot_page`]: the root CNode, the
///    page that keeps the boot CNodes' original capabilities, and a fixed
///    [`crate::cap::boot::UNTYPED_CNODES`] untyped CNodes, enough for
///    [`untyped::MAX_PIECES`] pieces whatever the pages taken do to the free
///    set; the scheduler's boot objects' pages (C12); the interrupt table
///    and the LPI tables (C13b, [`crate::irq::reserve`], with
///    [`boot_run`]), with every SMMU turned off and every stream aborting
///    (C20a, [`crate::smmu::quiesce`]); the root job's record, the boot
///    memory objects' records and the word-wait table's two pages (C15); the
///    log ring's eventcount (C17a; `crate::log_ring`); and, when the initial
///    image has a root server, its address space's and start area's pages
///    (C17b; [`crate::root::take_pages`]);
/// 2. seals the boot allocator;
/// 3. divides what is left, and the device memory, into pieces, zeroing the
///    RAM, gives the root job's store one RAM piece when there is a root
///    server (C17b; [`untyped`]), and puts an untyped capability to
///    each other piece in the untyped CNodes;
/// 4. builds the root server's objects, mappings and startup block (C17b;
///    [`crate::root::place`]), whose mapping records the store's piece pays
///    for. The startup block tells the root server where the pieces lie:
///    the ranges step 3 divided, without the store's piece (C19a; K91;
///    [`kmem::untyped::boot_ranges`]).
///
/// Other cores' pages are taken earlier, in [`init`]; later chunks take
/// their boot objects in step 1.
pub fn seal() {
    // A second seal would give the same memory out twice as untyped
    // memory (ADR 0048, rule 1); a seal before `init` would give it all.
    assert!(
        INIT_DONE.load(Ordering::Relaxed),
        "mm::seal runs before mm::init"
    );
    assert!(!SEALED.swap(true, Ordering::Relaxed), "mm::seal runs twice");
    let root = boot_page();
    let originals = boot_page();
    let cnodes: [u64; crate::cap::boot::UNTYPED_CNODES] = core::array::from_fn(|_| boot_page());
    // The scheduler's boot objects (C12): the scheduling-control CNode, the
    // first thread and its scheduling context, a page each.
    let sched = crate::sched::boot::Pages {
        control: boot_page(),
        thread: boot_page(),
        context: boot_page(),
    };
    // The interrupt table (C13b), from boot memory, as seL4's interrupt
    // state table is.
    crate::irq::reserve();
    // No device reaches memory from here on (C20a): the SMMUs stop before
    // the RAM is divided.
    crate::smmu::quiesce();
    // The root job's record, the boot memory objects' records and the
    // word-wait table (C15).
    let vm = crate::vm::boot::take_pages();
    // The log ring's eventcount (C17a), a kernel record no capability
    // names.
    let log_ring = boot_page();
    // The root server's address space and start area (C17b), after the
    // record's checks.
    let root_pages = crate::root::take_pages();
    // SAFETY: the one call, after `init` has returned; it holds the only
    // references to these until it returns.
    let (alloc, state, c) = unsafe { (BOOT_ALLOC.get_mut(), STATE.get_mut(), CLASSIFIED.get()) };
    alloc.seal();
    // The root job's store's boot piece (C17b), when there is a root
    // server to pay for: the smallest RAM piece of 8 MiB or more.
    let store = root_pages.map(|_| {
        kmem::untyped::store_piece(alloc.free().iter(), kmem::untyped::STORE_PIECE_BITS)
            .unwrap_or_else(|| panic!("no 8 MiB RAM piece for the root job's store"))
    });
    let mut space = crate::cap::boot::BootSpace::new(root, originals, cnodes);
    crate::cap::boot::place_scheduling(sched);
    crate::cap::boot::place_interrupt_control();
    crate::cap::boot::place_device_control();
    crate::cap::boot::place_power();
    crate::vm::boot::place(vm);
    crate::log_ring::place(log_ring);
    crate::framebuffer::place();
    let t = untyped::build(
        alloc.free(),
        &c.device,
        store,
        |piece| crate::cap::boot::give_store_piece(&piece),
        |piece| space.add_untyped(&piece),
    );
    if let Some(p) = root_pages {
        let ranges =
            kmem::untyped::boot_ranges(alloc.free().iter(), c.device.iter(), store, t.ram_end);
        state.report.ranges_left_out = crate::root::place(p, vm.records, &space, ranges);
    }
    state.report.untyped_bytes = t.ram_bytes;
    state.report.ram_pieces = t.ram;
    state.report.device_pieces = t.device;
    state.report.untyped_caps = space.untyped_count();
    state.report.store_boot_pieces = t.store;
    state.report.dropped_pieces = t.dropped;
    state.report.dropped_bytes = t.dropped_bytes;
    state.report.boot_pages_bytes = alloc.taken().total();
}

/// What boot memory came to.
pub fn report() -> Report {
    // SAFETY: written only by `init` and `seal`, during boot.
    unsafe { STATE.get() }.report
}

/// The interrupt controller's frames, by role, as the device tree gave
/// them. `None` before [`init`].
pub fn gic_layout() -> Option<&'static GicLayout> {
    // SAFETY: written only by `init`, during boot.
    unsafe { DEVICES.get() }.layout.as_ref()
}

/// The `phandle` of the interrupt controller's node, if it has one. `None`
/// before [`init`].
pub fn gic_phandle() -> Option<u32> {
    // SAFETY: written only by `init`, during boot.
    unsafe { DEVICES.get() }.gic_phandle
}

/// The enabled SMMUs, in the device tree's order (C20a). None before
/// [`init`].
pub fn smmus() -> impl Iterator<Item = devices::Smmu> {
    // SAFETY: written only by `init`, during boot.
    unsafe { DEVICES.get() }.smmus()
}

/// How many disabled SMMUs the device tree has (C20a).
pub fn disabled_smmus() -> usize {
    // SAFETY: written only by `init`, during boot.
    unsafe { DEVICES.get() }.disabled_smmus
}

/// The end of the RAM that becomes untyped memory: what an SMMU must reach
/// (C20a).
pub fn ram_end() -> u64 {
    classified()
        .usable
        .iter()
        .map(|(_, e)| e)
        .max()
        .unwrap_or(0)
}

/// The device-window address of `[pa, pa + size)`, if `init` mapped it as
/// part of an interrupt-controller frame or an SMMU's registers.
pub fn device_va(pa: u64, size: u64) -> Option<u64> {
    let end = pa.checked_add(size)?;
    let s = state();
    s.gic[..s.gic_len]
        .iter()
        .chain(&s.smmu[..s.smmu_len])
        .find(|&&(base, len, _)| base <= pa && end <= base + len)
        .map(|&(base, _, va)| va + (pa - base))
}

/// The device tree, through the direct map: for the bring-up of the other
/// cores (C12), and for tests that read it again.
pub fn device_tree() -> Option<fdt::Fdt<'static>> {
    // SAFETY: `init` recorded the boot information's direct-map address.
    let (info, _) = unsafe { crate::boot_info(state().boot_info) }?;
    let (pa, len) = info.device_tree()?;
    let va = layout::direct_va(pa)?;
    // SAFETY: the device tree, which the direct map keeps read-only.
    unsafe { crate::device_tree(va, len) }
}

/// Whether the direct map covers all of `[pa, pa + len)`, read-write when
/// `write`: so the kernel may reach it through the direct map with that
/// access, as an IPC buffer's page (C14; K29).
pub fn direct_map_covers(pa: u64, len: u64, write: bool) -> bool {
    classified().direct_map_covers(pa, len, write)
}

/// Whether the memory map kept `[start, end)` writable, as the root
/// server's image (C17b; `crate::root`).
pub fn kept_writable_holds(start: u64, end: u64) -> bool {
    classified().kept_writable.contains(start, end)
}

/// The boot information, through the direct map, once [`init`] has run.
pub fn boot_information() -> Option<BootInfo<'static>> {
    // SAFETY: `init` recorded the boot information's direct-map address,
    // and the direct map keeps it read-only.
    unsafe { crate::boot_info(state().boot_info) }.map(|(info, _)| info)
}

/// The memory map, as `init` divided it.
fn classified() -> &'static Classified {
    // SAFETY: written only by `init`.
    unsafe { CLASSIFIED.get() }
}

/// What `init` recorded.
fn state() -> &'static State {
    // SAFETY: written only by `init` and `seal`, during boot.
    unsafe { STATE.get() }
}
