// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's boot build (C17b; kernel specification K80, K65 and
//! "What the root server receives"; ADR 0041, rule 3; ADR 0048, rules 1, 2
//! and 4).
//!
//! The stub found the initial image's `root-server` entry, planned it with
//! `aspis-elf`, copied and relocated it for its base, and recorded where
//! each segment lies (`bootinfo::RootServerImage`). The kernel parses no
//! ELF: it builds the rest from that record, in the calls below.
//!
//! 1. [`take_pages`], in `mm::seal` before the boot allocator is sealed:
//!    reads and checks the record (a malformed one panics, naming the
//!    field, since the boot information is trusted), and takes the address
//!    space's two pages and the start area's: the startup block, the IPC
//!    buffer, one thread-pointer page and a 256 KiB stack.
//! 2. [`place`], in `mm::seal` once the untyped pieces are built, and the
//!    root job's store holds its boot piece (`crate::mm::untyped`; K04):
//!    - two boot memory objects, contiguous, resident and mutable, of no
//!      job: the image, over the record's pages (record 6 of the boot
//!      memory objects' page), and the start area (record 7). The image's
//!      pages are kept writable: never untyped memory, and read-write in
//!      the direct map (`kmem::memmap`), so the kernel can write them, as
//!      a debugger's write through a writable mapping does (ADR 0061,
//!      rule 3);
//!    - the address space, from its two boot pages, its tables and mapping
//!      records the root job's (`kvm::space::init`; ADR 0048, rule 1);
//!    - their originals in originals slots 29 to 31, copies in root slots
//!      3, 32 and 33, and the bridge in root slot 34
//!      (`crate::cap::boot::place_root_server`);
//!    - the mappings, lazily, each copy a child of the original it came
//!      from, so the root server deleting or revoking its root slots'
//!      copies never unmaps its own image: every segment from the image
//!      object with its rights; the kernel interface library from its
//!      original, read-only data then executable code, as every process
//!      maps it; and the start area at the default layout
//!      (`aspis_startup_block::layout`), the startup block read-only, the
//!      rest read-write, none executable. Each names the largest fetch
//!      timeout, since a contiguous object has no pager to give a default;
//!    - the thread control block's two words, and the startup block (K65),
//!      with the request-ID prefix numbered 0 (K91), the ranges its untyped
//!      pieces were divided from (K91), and the feature word, 0 for now.
//! 3. [`start_thread`], in `kernel_main` once the scheduler has made the
//!    first thread and the log is configured: gives the first thread its
//!    root CNode and address space, registers its IPC buffer through the
//!    start area's original, so revoking root slot 33's copy can't
//!    unregister it, and writes its registers: the entry point, the
//!    stack's top, and `x0` the startup block's address. `TPIDR_EL0` stays
//!    0: the runtime sets it from the block (ADR 0060, rule 4). The thread
//!    stays suspended.
//! 4. [`publish_cpu_features`], at the end of
//!    [`crate::smp::start_secondaries`], once no other core will come
//!    online: writes the features every online core has into the startup
//!    block (C19a). **The thread must stay suspended until then,** since the
//!    root server reads its block once, at its start, and copies the word
//!    into every process it spawns.
//! 5. [`resume_thread`], in `kernel_main` after that: starts the root
//!    server (C19), in production and in a test build's boot mode
//!    (`crate::testing::boot`). In the kernel's own tests, the
//!    `root_server` test resumes the thread instead.
//!
//! Every page the kernel takes here is boot memory, never given back (ADR
//! 0048, rule 2).
//!
//! **A node without a root server stops** (C19a). Without a record, nothing
//! is built, and [`start_thread`] panics, in both flavors: nothing would
//! ever run (ADR 0073, rule 10). So does a fault in one of the root
//! server's threads that no handler takes ([`owns_thread`];
//! `crate::sched::fault`; ADR 0082, rule 6).

use crate::cap::boot as cboot;
use crate::cap::{self, boot::BootSpace};
use crate::mm::BootCell;
use crate::mm::phys::{DirectMem, Window};
use crate::vm::KStore;
use crate::vm::boot::{ROOT_IMAGE_RECORD, ROOT_START_RECORD, record};
use aspis_startup_block::layout::{self, StartArea};
use aspis_startup_block::{
    Cap as Named, Id, Image, Library, MAX_RANGES, MainThread, MemoryRange, Piece, SelfRecord,
    Writer, spawn_prefix,
};
use bootinfo::{RootServerImage, segment_flags};
use kcap::cap::Cap;
use kcap::rights::Rights;
use kmem::PAGE_SIZE;
use kvm::Obj;
use kvm::mapping::MapArgs;
use kvm::object::{self, Flags, Kind};

// The boot ABI's base and stack are the spawners' defaults (K65, K80).
const _: () = assert!(bootinfo::ROOT_SERVER_BASE == layout::PROGRAM_BASE);
const _: () = assert!(bootinfo::ROOT_SERVER_STACK == layout::DEFAULT_STACK);

/// The start area's pages, in the order of its object: the startup block,
/// the IPC buffer, the thread-pointer page, then the stack.
const BLOCK_PAGE: u64 = 0;
const IPC_PAGE: u64 = 1;
const TP_PAGE: u64 = 2;
const STACK_PAGE: u64 = 3;
/// The thread-pointer area's pages: one, since the stub refuses a root
/// server with `PT_TLS`.
const TP_PAGES: u64 = 1;
const STACK_PAGES: u64 = layout::DEFAULT_STACK / PAGE_SIZE;
const START_PAGES: u64 = STACK_PAGE + STACK_PAGES;

/// Map's rights words (`kvm::args::map_rights`).
const R: u64 = 1;
const RW: u64 = 3;
const RX: u64 = 5;

/// What [`take_pages`] took, for [`place`].
#[derive(Clone, Copy, Debug)]
pub struct Pages {
    record: RootServerImage,
    /// The address space's two pages.
    space: u64,
    /// The start area's [`START_PAGES`] pages.
    start: u64,
}

/// What [`place`] built, for [`start_thread`] and the tests.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub struct Placed {
    pub record: RootServerImage,
    /// The start area's addresses in the root server.
    pub area: StartArea,
    /// The start area's first page.
    pub start: u64,
    /// The address space's object.
    pub space: u64,
    /// The image object's and the start area's records.
    pub image_obj: Obj,
    pub start_obj: Obj,
    /// The startup block's length.
    pub block_len: usize,
    /// The physical address of its feature word, 8-aligned.
    pub features_at: u64,
}

/// Set by [`place`], once: during boot, on one core, before anything reads
/// it.
static PLACED: BootCell<Option<Placed>> = BootCell::new(None);

/// What [`place`] built, or `None` when the initial image has no root
/// server, which [`start_thread`] refuses.
pub fn placed() -> Option<Placed> {
    // SAFETY: written only by `place`, during boot.
    *unsafe { PLACED.get() }
}

/// Whether `t` is one of the root server's threads: its address space is
/// the root server's. Every thread the root server makes for itself has
/// that space, whoever made it, and a process it spawns has its own.
pub fn owns_thread(t: crate::sched::object::Tcb) -> bool {
    let Cap::AddressSpace { base, .. } = t.slot_cap(2) else {
        return false;
    };
    placed().is_some_and(|p| p.space == base)
}

/// The start area's layout: one thread-pointer page and the default stack
/// (module docs).
fn area() -> StartArea {
    match StartArea::new(TP_PAGES, layout::DEFAULT_STACK) {
        Some(a) => a,
        None => panic!("the default start area doesn't fit"),
    }
}

/// Reads and checks the root server's record (module docs): `None` when
/// the stub wrote none. Panics, naming the field, on a malformed one.
fn record_checked() -> Option<RootServerImage> {
    let info = crate::mm::boot_information()?;
    let r = match info.root_server_image()? {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    // Below the library: the program span's bound (K79).
    if let Err(e) = r.check(layout::LIBRARY_BASE) {
        panic!("{e}");
    }
    // At the default layout's program base, until C78 chooses others:
    // nothing below it is mapped (K65, "The default layout").
    assert_eq!(
        r.base,
        bootinfo::ROOT_SERVER_BASE,
        "bad root server record: the base"
    );
    let Some((s, e)) = r.phys_span() else {
        panic!("bad root server record: the segments' physical addresses");
    };
    // One contiguous object, in pages the memory map kept writable, which
    // the direct map covers read-write (ADR 0048, rule 4).
    assert!(
        crate::mm::kept_writable_holds(s, e) && crate::mm::direct_map_covers(s, e - s, true),
        "bad root server record: its pages {s:#x}..{e:#x} aren't the memory map's root server image"
    );
    Some(r)
}

/// Checks the record and takes the root server's boot pages, before the
/// seal (module docs, step 1). `None` without a record.
pub fn take_pages() -> Option<Pages> {
    let record = record_checked()?;
    Some(Pages {
        record,
        // An address space is 8 KiB, aligned to its size.
        space: crate::mm::boot_run(2, 2 * PAGE_SIZE),
        start: crate::mm::boot_run(START_PAGES, PAGE_SIZE),
    })
}

/// The capability to a boot memory object at `rec`, with read and write.
fn object_cap(rec: Obj) -> Cap {
    Cap::MemoryObject {
        ptr: rec.0,
        rights: Rights::READ.union(Rights::WRITE),
        binding: None,
        page: 0,
    }
}

/// Maps `pages` pages of the object whose capability is in the original
/// `src`, from page `offset`, at `va` of the address space `space`, with
/// the rights word `rights` (module docs).
fn map(space: &Cap, src: u64, va: u64, offset: u64, pages: u64, rights: u64) {
    let a = MapArgs {
        va,
        offset,
        pages,
        rights,
        // A contiguous object has no pager, so no default timeout.
        timeout: kvm::MAX_TIMEOUT,
    };
    if let Err(e) = kvm::mapping::map(&mut KStore, cboot::original(src), space, &a) {
        panic!("can't map the root server's pages at {va:#x}: {e:?}");
    }
}

/// Map's rights word for a segment's flags. The record's check refused
/// writable and executable.
fn rights_of(flags: u32) -> u64 {
    if flags & segment_flags::X != 0 {
        RX
    } else if flags & segment_flags::W != 0 {
        RW
    } else {
        R
    }
}

/// The library's object, from its original, and its size and code
/// segment, in pages.
fn library() -> (u64, u64, u64) {
    let Cap::MemoryObject { ptr, .. } = cap::cap(cboot::original(cboot::ORIGINAL_LIBRARY)) else {
        panic!("the library's original isn't a memory object");
    };
    let size = object::read(&KStore, Obj(ptr)).map_or(0, |r| r.size);
    let Some((first, pages)) = object::library_code(&KStore, Obj(ptr)) else {
        panic!("the library's object has no code segment");
    };
    (size, first, pages)
}

/// The names the startup block's CAPS record gives the root server's boot
/// capabilities, and their addresses at depth 64 (kernel specification,
/// "What the root server receives"; a proposal C19 may revise). Each is
/// named through the bridge, `34 << 7 | r`, which resolves all 64 bits at
/// root slot `r`: so the address both invokes what the slot holds, a CNode
/// included, and names the slot for a CNode operation, such as the spawn
/// engine's copy of a capability it gives a child. Empty slots are left
/// out.
const CAPS: [(&str, u64); 18] = [
    (
        "sched_control",
        cboot::address(cboot::ROOT_BRIDGE, cboot::SCHED_CONTROL),
    ),
    (
        "irq_control",
        cboot::address(cboot::ROOT_BRIDGE, cboot::IRQ_CONTROL),
    ),
    (
        "root_job",
        cboot::address(cboot::ROOT_BRIDGE, cboot::ROOT_JOB),
    ),
    (
        "initial_image",
        cboot::address(cboot::ROOT_BRIDGE, cboot::INITIAL_IMAGE),
    ),
    (
        "device_tree",
        cboot::address(cboot::ROOT_BRIDGE, cboot::DEVICE_TREE),
    ),
    (
        "boot_info",
        cboot::address(cboot::ROOT_BRIDGE, cboot::BOOT_INFO),
    ),
    (
        "framebuffer",
        cboot::address(cboot::ROOT_BRIDGE, cboot::FRAMEBUFFER),
    ),
    ("seed", cboot::address(cboot::ROOT_BRIDGE, cboot::SEED)),
    (
        "library",
        cboot::address(cboot::ROOT_BRIDGE, cboot::LIBRARY),
    ),
    (
        "log_ring",
        cboot::address(cboot::ROOT_BRIDGE, cboot::LOG_RING),
    ),
    (
        "boot_framebuffer",
        cboot::address(cboot::ROOT_BRIDGE, cboot::BOOT_FRAMEBUFFER),
    ),
    (
        "root_image",
        cboot::address(cboot::ROOT_BRIDGE, cboot::ROOT_IMAGE),
    ),
    (
        "root_start",
        cboot::address(cboot::ROOT_BRIDGE, cboot::ROOT_START),
    ),
    (
        "root_cnode_bridge",
        cboot::address(cboot::ROOT_BRIDGE, cboot::ROOT_BRIDGE),
    ),
    (
        "device_control",
        cboot::address(cboot::ROOT_BRIDGE, cboot::DEVICE_CONTROL),
    ),
    ("power", cboot::address(cboot::ROOT_BRIDGE, cboot::POWER)),
    (
        "panic_region",
        cboot::address(cboot::ROOT_BRIDGE, cboot::PANIC_REGION),
    ),
    (
        "disk_key",
        cboot::address(cboot::ROOT_BRIDGE, cboot::DISK_KEY),
    ),
];

// SELF, UNTYPED's first slot and CAPS are the shared table's
// (`aspis_startup_block::root_server`), which the golden block
// `root-server` is written from: the same SELF, field by field; UNTYPED
// from the same slot; the same names, in the same order, each the same
// root slot through the same bridge; and the same slot for the page with the
// genesis slot's key, which has no name since the block is full.
const _: () = {
    use aspis_startup_block::root_server as shared;
    assert!(shared::BRIDGE == cboot::ROOT_BRIDGE && shared::RADIX == cboot::RADIX);
    let (k, s) = (self_record(), shared::self_record());
    assert!(
        k.root_cnode == s.root_cnode
            && k.radix == s.radix
            && k.guard_size == s.guard_size
            && k.guard == s.guard
            && k.address_space == s.address_space
            && k.main_thread == s.main_thread
            && k.main_sc == s.main_sc
            && k.fault_endpoint == s.fault_endpoint
            && k.manager_session == s.manager_session
            && k.first_free == s.first_free
    );
    assert!(
        cboot::address(cboot::FIRST_UNTYPED_CNODE, 0) == shared::FIRST_UNTYPED << shared::RADIX
    );
    assert!(CAPS.len() == shared::CAPS.len());
    let mut i = 0;
    while i < CAPS.len() {
        let (name, address) = CAPS[i];
        let (want, r) = shared::CAPS[i];
        assert!(same(name, want) && address == shared::bridged(r));
        // The one slot without a name.
        assert!(r != shared::SLOT_KEY);
        i += 1;
    }
    assert!(cboot::SLOT_KEY == shared::SLOT_KEY);
};

/// Whether two names are the same, at compile time.
const fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The root slot a CAPS address names: through the bridge, its low bits.
const fn root_slot_of(address: u64) -> u64 {
    if address >> cboot::RADIX == cboot::ROOT_BRIDGE {
        address & (cboot::SLOTS - 1)
    } else {
        address >> cboot::RADIX
    }
}

/// The root server's SELF record (K65): the root CNode named through the
/// bridge, at radix 7 with its 50-bit guard of zeros, so a root slot `r`
/// is the address `r << 7`.
pub const fn self_record() -> SelfRecord {
    SelfRecord {
        root_cnode: cboot::address(cboot::ROOT_BRIDGE, cboot::ROOT_SELF),
        radix: cboot::RADIX,
        guard_size: cboot::ROOT_GUARD_BITS,
        guard: 0,
        address_space: cboot::address(cboot::ROOT_SPACE, 0),
        main_thread: cboot::address(cboot::FIRST_THREAD, 0),
        main_sc: cboot::address(cboot::FIRST_CONTEXT, 0),
        fault_endpoint: 0,
        manager_session: 0,
        first_free: cboot::address(cboot::FIRST_FREE, 0),
    }
}

/// What [`write_block`] wrote.
struct WrittenBlock {
    /// The block's length.
    len: usize,
    /// Its feature word's offset.
    features_at: usize,
    /// How many ranges, past [`MAX_RANGES`], it doesn't hold.
    ranges_left_out: usize,
}

/// Writes the startup block into the zeroed page at `pa` (K65; module
/// docs). `ranges` is where the untyped pieces lie, each a start, an end
/// and whether it is device memory (K91): the first [`MAX_RANGES`] of them
/// go in the block, so the pieces the root server can't place are the last
/// ones.
fn write_block(
    pa: u64,
    r: &RootServerImage,
    a: &StartArea,
    space: &BootSpace,
    ranges: impl Iterator<Item = (u64, u64, bool)>,
) -> WrittenBlock {
    // SAFETY: the start area's first page, a boot page `take_pages` took
    // and zeroed, RAM the direct map covers read-write. Nothing else
    // refers to it until the root server runs, and this is the one
    // reference while the block is written.
    let page = unsafe { &mut *(DirectMem.va(pa) as *mut [u8; aspis_startup_block::PAGE]) };
    let mut w = Writer::new(page);
    let (lib_pages, _, _) = library();
    let fail = |what: &str, e: aspis_startup_block::Error| -> ! {
        panic!(
            "can't write the root server's startup block's {what}: {}",
            e.name()
        )
    };
    w.library(Library {
        base: layout::LIBRARY_BASE,
        size: lib_pages * PAGE_SIZE,
    })
    .unwrap_or_else(|e| fail("LIBRARY", e));
    let named = CAPS.iter().filter_map(|&(name, address)| {
        let r = root_slot_of(address);
        (!cap::cap(cboot::root_slot(r)).is_null()).then_some(Named {
            address,
            name: name.as_bytes(),
        })
    });
    w.caps(named).unwrap_or_else(|e| fail("CAPS", e));
    w.self_record(&self_record())
        .unwrap_or_else(|e| fail("SELF", e));
    // Piece k of the untyped CNodes, in their order, is the address
    // `(16 << 7) + k`: the CNodes are consecutive root slots of 128.
    let pieces = (0..space.untyped_count()).map(|k| match cap::cap(space.untyped_slot(k)) {
        Cap::Untyped { bits, device, .. } => Piece { bits, device },
        c => panic!("untyped slot {k} holds {c:x?}"),
    });
    w.untyped(cboot::address(cboot::FIRST_UNTYPED_CNODE, 0), pieces)
        .unwrap_or_else(|e| fail("UNTYPED", e));
    // No ID yet, and no eventcount: the root server is its node's first
    // process, which no manager names (K67).
    w.id(&Id::absent(0)).unwrap_or_else(|e| fail("ID", e));
    w.main_thread(&MainThread {
        stack_base: a.stack_base,
        stack_size: a.stack_size,
        guard_size: a.guard_size,
        ipc_buffer: a.ipc_buffer,
        thread_pointer: a.tp_base,
        ..MainThread::default()
    })
    .unwrap_or_else(|e| fail("MAIN_THREAD", e));
    w.image(&Image {
        base: r.base,
        phdrs: r.base + r.phdrs,
        phentsize: u64::from(r.phentsize),
        phnum: u64::from(r.phnum),
    })
    .unwrap_or_else(|e| fail("IMAGE", e));
    // The node's first process, number 0 (K91).
    w.request_prefix(spawn_prefix(0))
        .unwrap_or_else(|e| fail("REQUEST_ID_PREFIX", e));
    let mut ranges = ranges
        .map(|(start, end, device)| MemoryRange {
            base: start,
            size: end - start,
            device,
        })
        .peekable();
    if ranges.peek().is_some() {
        w.ranges(ranges.by_ref().take(MAX_RANGES))
            .unwrap_or_else(|e| fail("RANGES", e));
    }
    let ranges_left_out = ranges.count();
    // No features until every core has said what it has
    // (`publish_cpu_features`).
    let features_at = w
        .cpu_features(0)
        .unwrap_or_else(|e| fail("CPU_FEATURES", e));
    match w.finish() {
        Ok(written) => WrittenBlock {
            len: written.len,
            features_at,
            ranges_left_out,
        },
        Err(e) => fail("header", e),
    }
}

/// Builds the root server's objects, mappings and startup block, inside
/// `mm::seal` once the untyped pieces are placed (module docs, step 2).
/// `records` are the boot memory objects' records pages, `space` the boot
/// capability space, and `ranges` where its untyped pieces lie
/// ([`kmem::untyped::boot_ranges`]). Returns how many of the ranges the
/// startup block has no room for.
pub fn place(
    p: Pages,
    records: [u64; crate::vm::boot::RECORD_PAGES],
    space: &BootSpace,
    ranges: impl Iterator<Item = (u64, u64, bool)>,
) -> usize {
    let r = &p.record;
    let Some((span, span_end)) = r.phys_span() else {
        panic!("bad root server record: the segments' physical addresses");
    };
    let (image_obj, start_obj) = (
        record(records, ROOT_IMAGE_RECORD),
        record(records, ROOT_START_RECORD),
    );
    // Two mutable boot memory objects (ADR 0048, rule 2; K80).
    let flags = Flags::of(Kind::Contiguous);
    object::create_boot(
        &mut KStore,
        image_obj,
        span,
        (span_end - span) / PAGE_SIZE,
        flags,
    );
    object::create_boot(&mut KStore, start_obj, p.start, START_PAGES, flags);
    // The address space: the root job pays for its tables and records.
    kvm::space::init(&mut KStore, p.space, crate::vm::pool::root_job());
    let space_cap = Cap::AddressSpace {
        base: p.space,
        rights: Rights::READ.union(Rights::WRITE),
    };
    cboot::place_root_server(space_cap, object_cap(image_obj), object_cap(start_obj));

    // The image's segments, from the image object, with their rights.
    let first = r.segments().first().map_or(0, |s| s.offset);
    for s in r.segments() {
        map(
            &space_cap,
            cboot::ORIGINAL_ROOT_IMAGE,
            r.base + s.offset,
            (s.offset - first) / PAGE_SIZE,
            s.size / PAGE_SIZE,
            rights_of(s.flags),
        );
    }
    // The library: its read-only data, then exactly its code, executable,
    // whose copy goes under the library's original (ADR 0059, rule 3).
    let (_, code, code_pages) = library();
    if code > 0 {
        map(
            &space_cap,
            cboot::ORIGINAL_LIBRARY,
            layout::LIBRARY_BASE,
            0,
            code,
            R,
        );
    }
    map(
        &space_cap,
        cboot::ORIGINAL_LIBRARY,
        layout::LIBRARY_BASE + code * PAGE_SIZE,
        code,
        code_pages,
        RX,
    );
    // The start area, at the default layout, nothing executable.
    let a = area();
    let o = cboot::ORIGINAL_ROOT_START;
    map(&space_cap, o, a.block, BLOCK_PAGE, 1, R);
    map(&space_cap, o, a.ipc_buffer, IPC_PAGE, 1, RW);
    map(&space_cap, o, a.tp_base, TP_PAGE, TP_PAGES, RW);
    map(&space_cap, o, a.stack_base, STACK_PAGE, STACK_PAGES, RW);

    // The thread control block: word 0 kept for relibc, 0; word 8 the IPC
    // buffer's address (K65).
    let tcb = DirectMem.va(p.start + TP_PAGE * PAGE_SIZE);
    // SAFETY: the start area's thread-pointer page, a zeroed boot page in
    // the direct map read-write, which nothing else refers to yet.
    unsafe {
        core::ptr::write_volatile(tcb as *mut u64, 0);
        core::ptr::write_volatile((tcb + layout::TCB_IPC_BUFFER) as *mut u64, a.ipc_buffer);
    }
    let block_pa = p.start + BLOCK_PAGE * PAGE_SIZE;
    let block = write_block(block_pa, r, &a, space, ranges);
    // SAFETY: once, during boot, on one core; nothing reads it yet.
    let slot = unsafe { PLACED.get_mut() };
    assert!(slot.is_none(), "the root server is placed twice");
    *slot = Some(Placed {
        record: p.record,
        area: a,
        start: p.start,
        space: p.space,
        image_obj,
        start_obj,
        block_len: block.len,
        features_at: block_pa + block.features_at as u64,
    });
    block.ranges_left_out
}

/// Writes `features`, the features every online core has
/// (`aspis_startup_block::feature`), into the root server's startup block
/// (module docs, step 4). On the boot core, under the kernel lock, once no
/// other core will come online. Nothing without a root server.
pub fn publish_cpu_features(features: u64) {
    let Some(p) = placed() else {
        return;
    };
    let t = crate::sched::object::Tcb(crate::sched::boot::first_thread());
    assert!(
        !t.has(crate::sched::object::flag::RESUMED),
        "the root server started before its startup block was finished"
    );
    // SAFETY: the feature word of the startup block, in the start area's
    // first page: boot memory the direct map covers read-write, 8-aligned
    // (the writer aligns every payload). Only the root server also reads
    // it, through a read-only mapping, and it hasn't run. One aligned
    // 64-bit store.
    let word =
        unsafe { core::sync::atomic::AtomicU64::from_ptr(DirectMem.va(p.features_at) as *mut u64) };
    word.store(features.to_le(), core::sync::atomic::Ordering::Release);
}

/// Gives the first thread its spaces, its IPC buffer and its registers,
/// once the scheduler has made it, and logs where the root server is
/// (module docs, step 3). Panics if there is none. Under the kernel lock,
/// on the boot core.
pub fn start_thread() {
    let Some(p) = placed() else {
        panic!("the initial image has no root-server entry");
    };
    let thread = cboot::root_slot(cboot::FIRST_THREAD);
    if let Err(e) = crate::sched::thread::configure_space(
        thread,
        cboot::root_slot(cboot::ROOT_SELF),
        cboot::root_slot(cboot::ROOT_SPACE),
    ) {
        panic!("can't give the root server's thread its spaces: {e:?}");
    }
    // Through the original: revoking root slot 33's copy leaves it.
    let t = crate::sched::object::Tcb(crate::sched::boot::first_thread());
    let src = cboot::original(cboot::ORIGINAL_ROOT_START);
    let set = loop {
        match crate::ipc::buffer::set(t, Some(src), p.area.ipc_buffer, &mut cap::budget()) {
            Ok(r) => break r,
            Err(kcap::preempt::Preempted) => continue,
        }
    };
    if let Err(e) = set {
        panic!("can't register the root server's IPC buffer: {e:?}");
    }
    let mut regs = crate::sched::object::UserContext {
        pc: p.record.base + p.record.entry,
        sp: p.area.stack_top(),
        ..Default::default()
    };
    regs.x[0] = p.area.block;
    if let Err(e) = crate::sched::thread::write_registers(thread, &regs) {
        panic!("can't write the root server's registers: {e:?}");
    }
    crate::klog!(
        Info,
        "root",
        "root server: {} segments at {:#x}, entry +{:#x}",
        p.record.segments().len(),
        p.record.base,
        p.record.entry
    );
}

/// Starts the root server (module docs, 5). The caller holds the kernel lock
/// and then enters the scheduler, which runs the thread.
pub fn resume_thread() {
    if let Err(e) = crate::sched::thread::resume(cboot::root_slot(cboot::FIRST_THREAD)) {
        panic!("can't start the root server: {e:?}");
    }
}
