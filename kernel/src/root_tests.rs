// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of the root server's boot build (C17b; `crate::root`;
//! kernel specification K65 and K80, "What the root server receives"; ADR
//! 0048, rules 1, 2 and 4). A test image always carries a root server, the
//! test root program, so each test asserts that the boot built it. They
//! read what the boot made and change nothing: the `root_server` test
//! resumes the thread. The last ones give the root server's space threads
//! of their own, for the panic at a fault no one handles and the UART read
//! (C19a).

use crate::cap::{self, DirectSlots, boot as cboot};
use crate::ipc::testkit::{endpoint_obj, idle_thread_in, queue_len, scratch};
use crate::mm::phys::{DirectMem, Window};
use crate::root::{self, Placed};
use crate::sched::object::{Tcb, Wait, flag};
use crate::sched::testkit::{self, Spec};
use crate::sched::{fault, thread};
use crate::testing::user::Program;
use crate::testing::{catch, driver};
use crate::vm::{KStore, pool};
use aspis_startup_block::{Block, Piece, layout};
use bootinfo::segment_flags;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use kcap::SlotRef;
use kcap::cap::{Binding, Cap};
use kcap::slot;
use kmem::PAGE_SIZE;
use kvm::Obj;
use kvm::object::{self, Kind};

/// What the boot built: a test image always has a root server.
fn placed() -> Placed {
    match root::placed() {
        Some(p) => p,
        None => panic!("the test image's root server wasn't placed"),
    }
}

/// The mapping of `va` in the root server's address space: its record.
fn mapping(p: &Placed, va: u64) -> kvm::mapping::MapRec {
    match kvm::space::find(&KStore, p.space, va) {
        Some((_, r)) => r,
        None => panic!("the root server has nothing mapped at {va:#x}"),
    }
}

/// Whether `child` is a child of `parent` in the derivation tree: after
/// it, before anything at `parent`'s depth or shallower, one level deeper
/// (as `cap::tests`' own).
pub fn is_child(parent: SlotRef, child: SlotRef) -> bool {
    let d = slot::read(&DirectSlots, parent).depth;
    let mut at = slot::read(&DirectSlots, parent).next;
    while let Some(s) = at {
        let sl = slot::read(&DirectSlots, s);
        if sl.depth <= d {
            return false;
        }
        if s == child {
            return sl.depth == d + 1;
        }
        at = sl.next;
    }
    false
}

/// The object a root slot's memory-object capability names.
fn object_in(s: SlotRef) -> Obj {
    match cap::cap(s) {
        Cap::MemoryObject { ptr, .. } => Obj(ptr),
        c => panic!("{c:x?} isn't a memory object"),
    }
}

crate::kernel_test!(root_server_record_is_the_memory_maps, {
    let p = placed();
    let r = &p.record;
    // The record passed the kernel's checks at boot; check them again,
    // with the stub's base.
    assert_eq!(r.base, bootinfo::ROOT_SERVER_BASE);
    assert_eq!(r.check(layout::LIBRARY_BASE), Ok(()));
    let (s, e) = r.phys_span().unwrap();
    assert!(crate::mm::kept_writable_holds(s, e));
    assert!(crate::mm::direct_map_covers(s, e - s, true));
    // The image object covers the span, contiguous, resident and mutable,
    // of no job, in root slot 32; the start area likewise in root slot 33.
    let o = object::read(&KStore, p.image_obj).unwrap();
    assert_eq!(
        (o.flags.kind, o.param, o.size),
        (Kind::Contiguous, s, (e - s) / PAGE_SIZE)
    );
    assert!(o.flags.boot && !o.flags.immutable && !o.flags.outside_direct_map);
    assert_eq!(o.job, kvm::Job::NONE);
    let st = object::read(&KStore, p.start_obj).unwrap();
    assert_eq!(
        (st.flags.kind, st.param, st.size),
        (Kind::Contiguous, p.start, 67)
    );
    assert!(st.flags.boot && !st.flags.immutable);
    assert_eq!(object_in(cboot::root_slot(cboot::ROOT_IMAGE)), p.image_obj);
    assert_eq!(object_in(cboot::root_slot(cboot::ROOT_START)), p.start_obj);
    assert_eq!(
        object_in(cboot::original(cboot::ORIGINAL_ROOT_IMAGE)),
        p.image_obj
    );
    assert_eq!(
        object_in(cboot::original(cboot::ORIGINAL_ROOT_START)),
        p.start_obj
    );
    // The address space's tables and records are the root job's.
    assert_eq!(
        cap::cap(cboot::root_slot(cboot::ROOT_SPACE)),
        Cap::AddressSpace {
            base: p.space,
            rights: kcap::rights::Rights::READ.union(kcap::rights::Rights::WRITE)
        }
    );
    assert_eq!(kvm::space::job(&KStore, p.space), pool::root_job());
});

crate::kernel_test!(root_server_store_piece_is_the_smallest_of_8_mib, {
    // The store's first boot piece is the kernel's (K04): of at least 2^23
    // octets, and no RAM piece left in the untyped CNodes was a better
    // choice, smaller or as small and lower.
    assert!(pool::pieces() >= 1);
    let store = slot::cap(
        &DirectSlots,
        kjob::store::boot_slot(&crate::job::KJobs, kjob::Job(pool::root_job().0), 0)
            .expect("the store's boot piece"),
    );
    let Cap::Untyped {
        base: sb,
        bits: sbits,
        device: false,
        ..
    } = store
    else {
        panic!("the store's first piece is {store:x?}");
    };
    assert!(sbits >= kmem::untyped::STORE_PIECE_BITS);
    assert_eq!(crate::mm::report().store_boot_pieces, 1);
    cboot::for_each_untyped(|_, c| {
        if let Cap::Untyped {
            base,
            bits,
            device: false,
            ..
        } = c
            && bits >= kmem::untyped::STORE_PIECE_BITS
        {
            assert!(
                bits > sbits || (bits == sbits && base > sb),
                "the piece at {base:#x}, 2^{bits}, was a better choice than {sb:#x}, 2^{sbits}"
            );
        }
    });
});

crate::kernel_test!(root_server_maps_its_image_library_and_start_area, {
    let p = placed();
    let r = &p.record;
    // Each segment from the image object, with its rights, and its page
    // offset its physical address's.
    let first = r.segments()[0];
    for s in r.segments() {
        let m = mapping(&p, r.base + s.offset);
        assert_eq!(m.va, r.base + s.offset);
        assert_eq!(m.pages, s.size / PAGE_SIZE);
        assert_eq!(m.offset, (s.phys - first.phys) / PAGE_SIZE);
        assert_eq!(m.flags.write, s.flags & segment_flags::W != 0);
        assert_eq!(m.flags.exec, s.flags & segment_flags::X != 0);
        assert!(!(m.flags.write && m.flags.exec));
        assert_eq!(m.timeout, kvm::MAX_TIMEOUT);
    }
    // The entry point is mapped executable.
    assert!(mapping(&p, r.base + r.entry).flags.exec);
    // The library: read-only data, then executable code, its executable
    // mapping recorded in the space.
    let lib = mapping(&p, layout::LIBRARY_BASE);
    assert!(!lib.flags.write);
    let (code, _) = kvm::mapping::library_range(&KStore, p.space).unwrap();
    assert!(code >= layout::LIBRARY_BASE);
    assert!(mapping(&p, code).flags.exec);
    // The start area: the block read-only, the rest read-write, none
    // executable.
    let a = p.area;
    for (va, page, pages, write) in [
        (a.block, 0, 1, false),
        (a.ipc_buffer, 1, 1, true),
        (a.tp_base, 2, 1, true),
        (a.stack_base, 3, 64, true),
    ] {
        let m = mapping(&p, va);
        assert_eq!((m.va, m.offset, m.pages), (va, page, pages), "at {va:#x}");
        assert_eq!(m.flags.write, write, "at {va:#x}");
        assert!(!m.flags.exec, "at {va:#x}");
    }
    // Nothing in the guard pages around them.
    for va in [
        layout::START_TOP - PAGE_SIZE,
        a.block - PAGE_SIZE,
        a.ipc_buffer - PAGE_SIZE,
        a.stack_base - PAGE_SIZE,
    ] {
        assert!(
            kvm::space::find(&KStore, p.space, va).is_none(),
            "at {va:#x}"
        );
    }
    // Each mapping's copy is a child of the original, not of a root slot's
    // copy: originals 30 for the image, 21 for the library and 31 for the
    // start area. So the root server can revoke or delete its copies in
    // root slots 32, 13 and 33 without unmapping itself (`crate::root`,
    // step 2), and those copies have no children.
    let library = object_in(cboot::original(cboot::ORIGINAL_LIBRARY));
    let mut n = 0;
    let mut at = kvm::space::first(&KStore, p.space);
    while let Some(m) = at {
        let rec = kvm::mapping::read(&KStore, m);
        let original = match kvm::mapping::copy_of(&KStore, m) {
            Cap::MemoryObject { ptr, .. } if ptr == p.image_obj.0 => cboot::ORIGINAL_ROOT_IMAGE,
            Cap::MemoryObject { ptr, .. } if ptr == p.start_obj.0 => cboot::ORIGINAL_ROOT_START,
            Cap::MemoryObject { ptr, .. } if ptr == library.0 => cboot::ORIGINAL_LIBRARY,
            c => panic!("the mapping at {:#x} copies {c:x?}", rec.va),
        };
        assert!(
            is_child(cboot::original(original), SlotRef(m.0 + kvm::mapping::SLOT)),
            "the mapping at {:#x} isn't original {original}'s child",
            rec.va
        );
        n += 1;
        at = kvm::space::next(&KStore, m);
    }
    assert_eq!(n, r.segments().len() + 2 + 4);
    for root_copy in [cboot::ROOT_IMAGE, cboot::ROOT_START, cboot::LIBRARY] {
        assert!(
            kcap::mdb::first_child(&DirectSlots, cboot::root_slot(root_copy)).is_none(),
            "root slot {root_copy} has a child"
        );
    }
});

crate::kernel_test!(root_server_thread_is_ready_to_start, {
    let p = placed();
    let t = Tcb(crate::sched::boot::first_thread());
    // Its IPC buffer is the start area's page 1, registered through the
    // original, so its copy in slot 7 is the original's child.
    let c = t.slot_cap(Binding::IpcBuffer.thread_slot());
    assert!(matches!(
        c,
        Cap::MemoryObject {
            binding: Some(Binding::IpcBuffer),
            page: 1,
            ptr,
            ..
        } if ptr == p.start_obj.0
    ));
    let s7 = t.slot(Binding::IpcBuffer.thread_slot());
    assert!(slot::read(&DirectSlots, s7).depth == 1);
    let (va, pa) = crate::ipc::object::with_ipc(t, |s| (s.buf_va, s.buf_pa));
    assert_eq!((va, pa), (p.area.ipc_buffer, p.start + PAGE_SIZE));
    let o = object::read(&KStore, p.start_obj).unwrap();
    assert_eq!((o.buffers.count, o.pinned), (1, 1));
    // Its registers: the entry, the stack's top and the block; TPIDR_EL0
    // is the runtime's to set.
    let ctx = t.with(|b| b.ctx);
    assert_eq!(ctx.pc, p.record.base + p.record.entry);
    assert_eq!(ctx.sp, p.area.stack_top());
    assert_eq!(ctx.x[0], p.area.block);
    assert_eq!(ctx.tpidr, 0);
    // Suspended until the root_server test starts it.
    assert!(!t.has(crate::sched::object::flag::RESUMED));
});

crate::kernel_test!(root_server_startup_block_matches_the_boot, {
    let p = placed();
    let a = p.area;
    // SAFETY: the start area's block page, a boot page in the direct map
    // that only the root server, which hasn't run, reads.
    let page = unsafe {
        core::slice::from_raw_parts(DirectMem.va(p.start) as *const u8, PAGE_SIZE as usize)
    };
    let b = match Block::decode(page) {
        Ok(b) => b,
        Err(e) => panic!("the root server's startup block: {}", e.name()),
    };
    assert_eq!(b.minor, aspis_startup_block::MINOR);
    let lib = object::read(&KStore, object_in(cboot::original(cboot::ORIGINAL_LIBRARY))).unwrap();
    assert_eq!(
        (b.library.base, b.library.size),
        (layout::LIBRARY_BASE, lib.size * PAGE_SIZE)
    );
    assert_eq!(b.self_, root::self_record());
    assert_eq!(b.self_.first_free, cboot::FIRST_FREE << cboot::RADIX);
    assert_eq!(b.memory_endpoint, None);
    assert_eq!(b.environment, None);
    assert!(!b.id.present && b.id.eventcount == 0);
    // CAPS: every named slot holds what its name says.
    let caps = b.caps.unwrap();
    let get = |n: &str| caps.get(n);
    assert_eq!(
        get("root_job"),
        Some(cboot::address(cboot::ROOT_BRIDGE, cboot::ROOT_JOB))
    );
    assert_eq!(
        get("irq_control"),
        Some(cboot::address(cboot::ROOT_BRIDGE, cboot::IRQ_CONTROL))
    );
    assert_eq!(
        get("library"),
        Some(cboot::address(cboot::ROOT_BRIDGE, cboot::LIBRARY))
    );
    assert_eq!(
        get("log_ring"),
        Some(cboot::address(cboot::ROOT_BRIDGE, cboot::LOG_RING))
    );
    // Named exactly when the machine has one (C24).
    assert_eq!(
        get("boot_framebuffer"),
        crate::framebuffer::present()
            .then(|| cboot::address(cboot::ROOT_BRIDGE, cboot::BOOT_FRAMEBUFFER))
    );
    assert_eq!(
        get("root_image"),
        Some(cboot::address(cboot::ROOT_BRIDGE, cboot::ROOT_IMAGE))
    );
    assert_eq!(
        get("root_start"),
        Some(cboot::address(cboot::ROOT_BRIDGE, cboot::ROOT_START))
    );
    assert_eq!(
        get("sched_control"),
        Some(cboot::address(cboot::ROOT_BRIDGE, cboot::SCHED_CONTROL))
    );
    assert_eq!(
        get("root_cnode_bridge"),
        Some(cboot::address(cboot::ROOT_BRIDGE, cboot::ROOT_BRIDGE))
    );
    // Each address invokes its slot, and names it at depth 64 for a CNode
    // operation: the bridge resolves all 64 bits at the slot.
    for c in caps.iter() {
        let (s, _) = cap::lookup_cap(c.address)
            .unwrap_or_else(|e| panic!("{} at {:#x}: {e:?}", c.name_str(), c.address));
        assert!(!cap::cap(s).is_null(), "{}", c.name_str());
        let slot = cap::lookup_slot(c.address, 64)
            .unwrap_or_else(|e| panic!("{} at {:#x}: {e:?}", c.name_str(), c.address));
        assert_eq!(slot, s, "{}", c.name_str());
    }
    // The boot memory objects, by name, each named exactly when the boot
    // filled its slot.
    let names = [
        "initial_image",
        "device_tree",
        "boot_info",
        "framebuffer",
        "seed",
        "panic_region",
        "disk_key",
    ];
    let rows = crate::vm::boot::OBJECTS;
    for (row, name) in rows.iter().zip(names) {
        let r = row.root;
        let filled = !cap::cap(cboot::root_slot(r)).is_null();
        assert_eq!(
            get(name),
            filled.then(|| cboot::address(cboot::ROOT_BRIDGE, r)),
            "{name}"
        );
    }
    // The last one has no name, since the block is full: the page with the
    // genesis slot's key (C25). Its slot is filled exactly when the boot has
    // the page, and nothing in CAPS leads to it. The root server finds it by
    // the shared constant.
    assert_eq!(rows.len(), names.len() + 1);
    let slot_key = aspis_startup_block::root_server::SLOT_KEY;
    assert_eq!(rows[names.len()].root, slot_key);
    let slot = cboot::root_slot(slot_key);
    assert_eq!(!cap::cap(slot).is_null(), crate::testing::slot_key());
    for c in caps.iter() {
        let named = cap::lookup_slot(c.address, 64).unwrap();
        assert_ne!(named, slot, "{}", c.name_str());
    }
    assert!(
        get("initial_image").is_some(),
        "the boot has an initial image"
    );
    // UNTYPED: the untyped CNodes' pieces at boot, in their order.
    let u = b.untyped.unwrap();
    assert_eq!(u.first, cboot::FIRST_UNTYPED_CNODE << cboot::RADIX);
    assert_eq!(u.len(), crate::mm::report().untyped_caps);
    let m = crate::mm::report();
    let (ram, dev) = u.iter().fold(
        (0, 0),
        |(r, d), (_, Piece { device, .. })| {
            if device { (r, d + 1) } else { (r + 1, d) }
        },
    );
    assert_eq!(
        (ram + 1, dev),
        (m.ram_pieces, m.device_pieces),
        "the store's piece is left out"
    );
    // RANGES (K91): divided as the boot divided them, they give every
    // untyped capability's own base, size and device bit, in the CNodes'
    // order, and nothing past the last. Earlier tests may have emptied a
    // slot, never changed what a piece names.
    let ranges = b.ranges.unwrap();
    assert_eq!(crate::mm::report().ranges_left_out, 0);
    let told = |k| kmem::untyped::piece_at(ranges.iter().map(|r| (r.base, r.end(), r.device)), k);
    let mut checked = 0;
    for (k, (address, p)) in u.iter().enumerate() {
        let Some((base, bits, device)) = told(k) else {
            panic!("RANGES has no piece {k}");
        };
        assert_eq!((bits, device), (p.bits, p.device), "piece {k}");
        let s = cap::lookup_slot(address, 64).unwrap();
        if let Cap::Untyped {
            base: real,
            bits: real_bits,
            device: real_device,
            ..
        } = cap::cap(s)
        {
            assert_eq!(
                (base, bits, device),
                (real, real_bits, real_device),
                "piece {k}"
            );
            checked += 1;
        }
    }
    assert!(told(u.len()).is_none(), "RANGES has more pieces");
    assert!(
        checked + 8 >= u.len(),
        "only {checked} of {} pieces were left to check",
        u.len()
    );
    // The node's first process: prefix number 0 (K91). The feature word is
    // 0 until every core is up (`root_server_features_are_every_cores`).
    assert_eq!(b.request_prefix, Some(*b"SPWN\0\0\0\0"));
    assert_eq!(b.cpu_features, Some(0));
    assert!(!crate::smp::settled());
    assert_eq!(b.unknown_count(), 0);
    // MAIN_THREAD and IMAGE.
    let t = b.main_thread;
    assert_eq!(
        (t.stack_base, t.stack_size, t.guard_size),
        (a.stack_base, layout::DEFAULT_STACK, layout::STACK_GUARD)
    );
    assert_eq!((t.ipc_buffer, t.thread_pointer), (a.ipc_buffer, a.tp_base));
    assert!(!t.has_tls());
    let r = &p.record;
    assert_eq!(
        (
            b.image.base,
            b.image.phdrs,
            b.image.phentsize,
            b.image.phnum
        ),
        (r.base, r.base + r.phdrs, 56, u64::from(r.phnum))
    );
    // The program headers it names are mapped read-only in the image.
    let ph = mapping(&p, b.image.phdrs);
    assert!(!ph.flags.write && !ph.flags.exec);
    // The thread control block: word 0 is 0, word 8 the IPC buffer.
    let tcb = DirectMem.va(p.start + 2 * PAGE_SIZE);
    // SAFETY: the start area's thread-pointer page, in the direct map.
    let words = unsafe {
        (
            core::ptr::read_volatile(tcb as *const u64),
            core::ptr::read_volatile((tcb + 8) as *const u64),
        )
    };
    assert_eq!(words, (0, a.ipc_buffer));
    assert!(p.block_len <= PAGE_SIZE as usize);
});

// Once every core is up, the startup block holds what all of them have
// (C19a): FEAT_RNG exactly where the processor has it, which the
// Cortex-A72 hasn't and QEMU's `max` has. The root server hasn't run yet.
crate::kernel_smp_test!(root_server_features_are_every_cores, {
    use aspis_startup_block::feature;
    let p = placed();
    assert!(crate::smp::settled());
    assert!(!Tcb(crate::sched::boot::first_thread()).has(crate::sched::object::flag::RESUMED));
    // This core's own register, against what it recorded.
    let me = crate::sched::percore::this_core().index;
    let mine = if crate::mm::arch::has_rng() {
        feature::RNG
    } else {
        0
    };
    assert_eq!(crate::smp::start::features_of(me), mine);
    // The implementer and the part: Arm's Cortex-A72, and QEMU's `max`,
    // which names no implementer and part 0x51, a Q.
    let midr = crate::mm::arch::midr();
    match (midr >> 24 & 0xff, midr >> 4 & 0xfff) {
        (0x41, 0xd08) => assert_eq!(mine, 0, "a Cortex-A72 with FEAT_RNG"),
        (0, 0x51) => assert_eq!(mine, feature::RNG, "QEMU's max without FEAT_RNG"),
        _ => {}
    }
    crate::klog!(Info, "test", "MIDR {:#x}, feature word {}", midr, mine);
    // QEMU's cores are all alike, so each recorded the same.
    for k in (0..kirq::MAX_CORES).filter(|&k| crate::smp::is_online(k)) {
        assert_eq!(crate::smp::start::features_of(k), mine, "core {k}");
    }
    // SAFETY: the start area's block page, a boot page in the direct map
    // that only the root server, which hasn't run, reads.
    let page = unsafe {
        core::slice::from_raw_parts(DirectMem.va(p.start) as *const u8, PAGE_SIZE as usize)
    };
    let b = match Block::decode(page) {
        Ok(b) => b,
        Err(e) => panic!("the root server's startup block: {}", e.name()),
    };
    assert_eq!(b.cpu_features, Some(mine));
    assert_eq!(
        p.features_at,
        p.start + b.cpu_features_offset().unwrap() as u64
    );
});

/// The thread capability's slot and the thread that the tests below fault
/// or watch: `catch::panics` and the driver take functions, which capture
/// nothing.
static FAULTING: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

fn faulting() -> (SlotRef, Tcb) {
    let s = SlotRef(FAULTING[0].load(Relaxed));
    (s, Tcb(FAULTING[1].load(Relaxed)))
}

fn set_faulting(s: SlotRef, t: Tcb) {
    FAULTING[0].store(s.0, Relaxed);
    FAULTING[1].store(t.0, Relaxed);
}

fn suspended() -> bool {
    !faulting().1.has(flag::RESUMED)
}

/// A data abort's syndrome and address, for a thread that never ran.
const ESR: u64 = 0x9200_0046;
const ADDRESS: u64 = 0x1000_0000;

/// Expects `run` to panic for the root server's thread `t`.
fn ends_the_node(t: Tcb, run: fn()) {
    let m = catch::panics(run);
    let want = format_args!(
        "root server thread {:#x}: unmapped fault at PC 0x400120, ESR {ESR:#x}, address {ADDRESS:#x}",
        t.0
    );
    let mut line = crate::log::Line::new();
    core::fmt::write(&mut line, want).unwrap();
    assert_eq!(m.as_str(), line.as_str());
}

crate::kernel_test!(a_fault_no_one_handles_in_a_root_server_thread_panics, {
    // ADR 0082, rule 6. Not the first thread but another of the root
    // server's, which never runs: the test raises its fault.
    let mut sc = scratch(20);
    let space = cboot::root_slot(cboot::ROOT_SPACE);
    let (s, t) = idle_thread_in(&mut sc, space, 10);
    assert!(root::owns_thread(t));
    assert!(root::owns_thread(Tcb(crate::sched::boot::first_thread())));
    let regs = crate::sched::object::UserContext {
        pc: 0x40_0120,
        ..Default::default()
    };
    thread::write_registers(s, &regs).unwrap();
    set_faulting(s, t);
    // With no fault endpoint, at the fault.
    ends_the_node(t, || {
        fault::raise(faulting().1, fault::Kind::Unmapped, ESR, ADDRESS);
    });
    // With one, the fault waits there for a handler, as any thread's.
    let (e, _) = endpoint_obj(&mut sc);
    thread::set_endpoint(s, Binding::FaultEndpoint, Some(e)).unwrap();
    fault::raise(t, fault::Kind::Unmapped, ESR, ADDRESS);
    assert_eq!((t.wait(), queue_len(e)), (Wait::FaultSend, 1));
    // Then the endpoint goes, with the fault still queued: the same end.
    ends_the_node(t, || {
        let _ = thread::set_endpoint(faulting().0, Binding::FaultEndpoint, None);
    });
    // The panic left the endpoint's copy in its slot, with no fault queued.
    assert_eq!((t.wait(), queue_len(e)), (Wait::None, 0));
    thread::set_endpoint(s, Binding::FaultEndpoint, None).unwrap();
    // A thread being destroyed says nothing (K50), whoever's it is, and one
    // in another space is suspended and logged.
    t.set(flag::DEAD, true);
    fault::raise(t, fault::Kind::Unmapped, ESR, ADDRESS);
    t.set(flag::DEAD, false);
    let other = testkit::space(&mut sc);
    let (_, u) = idle_thread_in(&mut sc, other, 10);
    assert!(!root::owns_thread(u));
    fault::raise(u, fault::Kind::Unmapped, ESR, ADDRESS);
    assert_eq!((u.wait(), u.has(flag::RESUMED)), (Wait::None, false));
    testkit::finish(sc);
});

crate::kernel_test!(the_uart_read_is_the_root_servers_alone, {
    // From a thread in another space, as in production from any: an
    // unknown system call.
    let mut sc = scratch(20);
    let u = testkit::spawn(&mut sc, Spec::of(Program::SvcUart));
    set_faulting(u.thread, u.tcb);
    assert!(
        driver::run_until(suspended, testkit::ms(2_000)),
        "the thread wasn't suspended"
    );
    let f = u.tcb.state().fault;
    assert_eq!(
        (f.kind, f.addr, f.esr & 0xffff),
        (fault::Kind::UnknownSyscall as u64, 0x1f01, 0x1f01)
    );
    assert_eq!(u.tcb.with(|b| b.ctx.x[..6].iter().sum::<u64>()), 0);
    testkit::finish(sc);
});

/// What the test root program reports, through the test trap's REPORT:
/// `STEP | n` as each of its steps R0 to R50 passes, or `SKIPPED | n` for one
/// that doesn't apply with no IOMMU, then [`DONE`]; on a panic, `u64::MAX`
/// and then its message, up to 32 little-endian words
/// (`aspis_rt::testing::fail`). `programs/test-root` holds the same numbers.
const STEP: u64 = 0x5200;
const STEPS: u64 = 51;
const SKIPPED: u64 = 0x5300;
/// The high 32 bits of a number for the log: then come the step and the
/// number, 16 bits each. A step may report some before it passes. They are
/// rescues, but for R40's and R48's. R40's is how many bodies were refused, in
/// the high 8 bits, and how many were cut short.
const NOTE: u64 = 0x4e4f_5445;
/// What R48's notes are about, in order: the longest of 200, and the median,
/// in microseconds, for each. The first is one request alone.
const TIMED: [&str; 7] = [
    "the first submit",
    "submit in a start-up test",
    "submit after it",
    "submit with a reseed",
    "generate",
    "generate_pr",
    "instantiate_child",
];

/// What the test puts in the UART's receive FIFO for R30 to read:
/// `programs/test-root` holds the same octets.
const TYPED: &[u8] = b"aspis";
const DONE: u64 = 0x52_444f_4e45;

/// The longest the test waits for the test root program: 120 s of the
/// virtual count, well inside `cargo xtask test`'s QEMU timeout of 300 s. The
/// program takes about 20 s on a fast host, 2 s or more of them in R42, which
/// waits for a refill of 1 s in each of its two runs, and 7 s in R49, whose
/// clients run for 3.2 s in each. On a slow host its time
/// grows, since its children have a small part of a core each: on one with
/// four times as much to run as it has cores, it took 36 s. The log says how
/// long it took.
const WAIT_S: u64 = 120;

/// The test root program's message after its panic report, from the
/// little-endian words that follow `u64::MAX`.
fn message(values: &[u64]) -> ([u8; 256], usize) {
    let mut m = [0u8; 256];
    let mut n = 0;
    for w in values.iter().take(32) {
        for b in w.to_le_bytes() {
            if b == 0 || n == m.len() {
                return (m, n);
            }
            m[n] = b;
            n += 1;
        }
    }
    (m, n)
}

/// Whether the first thread has stopped: it ended. A fault it had no
/// endpoint for panics.
fn stopped() -> bool {
    !Tcb(crate::sched::boot::first_thread()).has(crate::sched::object::flag::RESUMED)
}

/// The `root_server` test (C17b; `crate::testing`'s `ROOT_SERVER`, run
/// once, after every registered test): resumes the test root program and
/// checks that it reports each of its steps ([`STEPS`]), then ends.
///
/// Earlier tests reconfigure the first thread's scheduling context, and
/// one revokes root slot 1, which the thread's root CNode came from: the
/// test gives the thread its spaces, IPC buffer and registers again, as
/// the boot did, binds its context again, and configures it to 4 ms in
/// 10 ms on the boot core. The children the program spawns, and the thread
/// one of them makes, each get 1 ms in 10 ms on the boot core, at most four
/// at once. Those of the call steps, R19 to R29 and R40 to R49, share 6 ms of
/// the 10. So the
/// boot core's share admits them whatever the core count.
///
/// The program has no fault endpoint: a fault panics, naming it
/// (`crate::sched::fault`). A program that hasn't stopped after [`WAIT_S`]
/// seconds fails the test, naming the last step reported.
///
/// The test first puts [`TYPED`] in the UART's receive FIFO, through its
/// loopback, for the program's UART read (R30; K92).
pub fn root_server() {
    use crate::sched::context;
    use crate::sched::object::UserContext;
    use crate::testing::report;
    use core::fmt::Write as _;
    let p = placed();
    let first = cboot::root_slot(cboot::FIRST_THREAD);
    let t = Tcb(crate::sched::boot::first_thread());
    assert!(!t.has(flag::RESUMED), "the root server already runs");

    // Its spaces, its IPC buffer and its registers, as the boot gave them.
    thread::configure_space(
        first,
        cboot::root_slot(cboot::ROOT_SELF),
        cboot::root_slot(cboot::ROOT_SPACE),
    )
    .unwrap_or_else(|e| panic!("can't give the root server its spaces again: {e:?}"));
    if t.slot_cap(Binding::IpcBuffer.thread_slot()).is_null() {
        let src = cboot::original(cboot::ORIGINAL_ROOT_START);
        let set = loop {
            match crate::ipc::buffer::set(t, Some(src), p.area.ipc_buffer, &mut cap::budget()) {
                Ok(r) => break r,
                Err(kcap::preempt::Preempted) => continue,
            }
        };
        set.unwrap_or_else(|e| panic!("can't register the root server's IPC buffer: {e:?}"));
    }
    let mut regs = UserContext {
        pc: p.record.base + p.record.entry,
        sp: p.area.stack_top(),
        ..Default::default()
    };
    regs.x[0] = p.area.block;
    thread::write_registers(first, &regs)
        .unwrap_or_else(|e| panic!("can't write the root server's registers: {e:?}"));

    // Its scheduling context: the first one, bound to it, 4 ms in 10 ms on
    // the boot core.
    let ctx = cboot::root_slot(cboot::FIRST_CONTEXT);
    let Cap::SchedContext { ptr, .. } = cap::cap(ctx) else {
        panic!("root slot 5 holds {:x?}", cap::cap(ctx));
    };
    if t.state().sc != ptr {
        let _ = thread::unbind_context(first);
        let _ = thread::unbind_context_of(ctx, None);
        thread::bind_context(first, ctx)
            .unwrap_or_else(|e| panic!("can't bind the root server's context: {e:?}"));
    }
    let control = crate::sched::boot::control_slot(crate::sched::percore::this_core().index);
    context::configure(control, ctx, 4_000, 10_000, 0, 0)
        .unwrap_or_else(|e| panic!("can't configure the root server's context: {e:?}"));

    crate::uart::loop_back(TYPED);
    // QEMU also sends what it loops back: end its line in the log.
    crate::uart::write("\n");
    report::clear();
    thread::resume(first).unwrap_or_else(|e| panic!("can't resume the root server: {e:?}"));
    let (from, hz) = (crate::timer::now(), crate::timer::frequency());
    let held = driver::run_until(stopped, hz * WAIT_S);
    let ms = (crate::timer::now() - from) * 1_000 / hz;
    // The program stays as it stopped: suspended, its children gone.
    // Room for every step, the end, the notes, of which there are 36 now, and
    // a panic's 33 words: 121.
    let mut values = [0u64; 128];
    let mut n = 0;
    for v in report::values_of(t.0) {
        if n < values.len() {
            values[n] = v;
            n += 1;
        }
    }
    let values = &values[..n];
    let last_step = values.iter().rev().find(|&&v| v & !0xff == STEP);
    if !held {
        let pc = t.with(|b| b.ctx.pc);
        panic!(
            "the root server didn't stop within {WAIT_S} s: at PC {pc:#x}, last step {last_step:x?}"
        );
    }
    if let Some(i) = values.iter().position(|&v| v == u64::MAX) {
        let (m, len) = message(&values[i + 1..]);
        // The UTF-8 the message starts with, should a writer have cut a
        // character.
        let m = &m[..len];
        let text = match core::str::from_utf8(m) {
            Ok(t) => t,
            Err(e) => core::str::from_utf8(&m[..e.valid_up_to()]).unwrap_or_default(),
        };
        panic!("the root server panicked after step {last_step:x?}: {text}");
    }
    if !t.has(flag::DONE) {
        let f = t.state().fault;
        let x = t.with(|b| b.ctx.x);
        panic!(
            "the root server faulted after step {last_step:x?}: kind {}, ESR {:#x}, PC {:#x}, address {:#x}, x0 {:#x}, x1 {:#x}",
            f.kind, f.esr, f.pc, f.addr, x[0], x[1]
        );
    }
    // Every step, in order, then the end. The steps that show what an IOMMU
    // keeps a device from don't apply on a machine without one, and only
    // there (`programs/test-root/src/dma.rs`).
    let isolated = !crate::smmu::is_untranslated(kirq::msi::Rid::from_word(0));
    if !isolated {
        crate::uart::write("  (no IOMMU: R33 and R35 to R38, isolation, don't apply)\n");
    }
    let notes = |of: fn(u64) -> bool| {
        let notes = values.iter().filter(|v| **v >> 32 == NOTE);
        let split = notes.map(|v| (v >> 16 & 0xffff, v & 0xffff));
        split.filter(move |(step, _)| of(*step))
    };
    for (_, number) in notes(|step| step == 40) {
        let mut line = crate::log::Line::new();
        let (refused, cut) = (number >> 8, number & 0xff);
        let _ = writeln!(
            line,
            "  (R40: of 16 bodies taken back at any time, {cut} were cut short and {refused} refused)"
        );
        crate::uart::write(line.as_str());
    }
    for (step, number) in notes(|step| !matches!(step, 40 | 48)) {
        let mut line = crate::log::Line::new();
        let _ = writeln!(line, "  (R{step}: {number} rescues)");
        crate::uart::write(line.as_str());
    }
    let mut times = notes(|step| step == 48).map(|(_, us)| us);
    for what in TIMED {
        if let (Some(longest), Some(median)) = (times.next(), times.next()) {
            let mut line = crate::log::Line::new();
            let _ = writeln!(line, "  (R48: {what}: {longest} us, median {median} us)");
            crate::uart::write(line.as_str());
        }
    }
    let mut line = crate::log::Line::new();
    let _ = writeln!(line, "  (the test root program took {ms} ms)");
    crate::uart::write(line.as_str());
    let steps = || values.iter().copied().filter(|v| v >> 32 != NOTE);
    let expected = (0..STEPS)
        .map(|k| match k {
            33 | 35..=38 if !isolated => SKIPPED | k,
            _ => STEP | k,
        })
        .chain([DONE]);
    assert!(steps().eq(expected), "the root server reported {values:x?}");
    if crate::testing::keep_core() {
        print_core(&p);
    }
}

/// Where the test root program leaves R18's crash dump mapped, and the
/// most it writes: `programs/test-root`'s `DUMP_VIEW` and `DUMP_PAGES`.
const DUMP_VIEW: u64 = 0x0000_6200_0000_0000;
const DUMP_PAGES: u64 = 128;

/// Reads `out.len()` octets at `va` of the root server's space, as a
/// debugger's `read_memory` does (ADR 0061, rule 3): false for a range that
/// isn't all resident.
fn read_root(p: &Placed, va: u64, out: &mut [u8]) -> bool {
    loop {
        match kvm::debug::read(&mut KStore, p.space, va, out, &mut crate::syscall::budget()) {
            Ok(kvm::debug::Step::Helped) => continue,
            Ok(kvm::debug::Step::Done) => return true,
            Err(_) => return false,
        }
    }
}

/// For `cargo xtask test --keep-core` (`test.keep-core`): prints the test
/// root program's R18 dump as `core: <offset> <hex>` lines of 64 octets,
/// then `core: end <size>`, which xtask reassembles into an ELF core file.
/// The size is the furthest extent of its ELF header's program headers
/// and segments.
fn print_core(p: &Placed) {
    use core::fmt::Write as _;
    let mut h = [0u8; 64];
    if !read_root(p, DUMP_VIEW, &mut h) || h[..4] != *b"\x7fELF" {
        crate::uart::write("core: none\n");
        return;
    }
    let word = |b: &[u8], at: usize| {
        let mut w = [0u8; 8];
        w.copy_from_slice(&b[at..at + 8]);
        u64::from_le_bytes(w)
    };
    let half = |b: &[u8], at: usize| u64::from(u16::from_le_bytes([b[at], b[at + 1]]));
    let (phoff, phentsize, phnum) = (word(&h, 0x20), half(&h, 0x36), half(&h, 0x38));
    let mut size = phoff + phentsize * phnum;
    let mut ph = [0u8; 56];
    for i in 0..phnum {
        if phentsize < 56 || !read_root(p, DUMP_VIEW + phoff + i * phentsize, &mut ph) {
            crate::uart::write("core: bad program headers\n");
            return;
        }
        size = size.max(word(&ph, 0x08) + word(&ph, 0x20));
    }
    let size = size.min(DUMP_PAGES * PAGE_SIZE);
    let mut chunk = [0u8; 64];
    let mut at = 0;
    while at < size {
        let n = (size - at).min(64) as usize;
        if !read_root(p, DUMP_VIEW + at, &mut chunk[..n]) {
            crate::uart::write("core: not resident\n");
            return;
        }
        let mut line = crate::log::Line::new();
        let _ = write!(line, "core: {at:08x} ");
        for b in &chunk[..n] {
            let _ = write!(line, "{b:02x}");
        }
        crate::uart::write(line.as_str());
        crate::uart::write("\n");
        at += n as u64;
    }
    let mut line = crate::log::Line::new();
    let _ = write!(line, "core: end {size}");
    crate::uart::write(line.as_str());
    crate::uart::write("\n");
}
