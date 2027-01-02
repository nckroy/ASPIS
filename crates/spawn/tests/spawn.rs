// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The spawn engine against a model of the kernel (`common`): what a
//! spawn makes and where, the refusals, the cleanup after a failure at
//! every call, the ID's write and teardown; and each shape of executable
//! the engine loads differently: a `PT_TLS` template, zero-filled pages
//! past a clone, a writable segment with no file data, RELRO covering
//! part of a clone or its zero pages, a stack size, and a read-only
//! segment with a zero-filled tail.

#![allow(clippy::result_large_err)]

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use aspis_elf::writer::{Phdr, Rela, Writer, layout};
use aspis_elf::{
    DT_RELASZ, PF_R, PF_W, PT_GNU_RELRO, PT_GNU_STACK, PT_LOAD, PT_PHDR, PT_TLS, RELA_LEN,
};
use aspis_rt::abi::{cnode_v1, untyped_v1};
use aspis_rt::kernel::{AddressSpace, Endpoint, Job, Object, SchedControl, Thread};
use aspis_rt::slots::Slots;
use aspis_rt::untyped::Piece;
use aspis_rt::window::Area;
use aspis_spawn::{
    Begin, Config, Executable, IdError, IdPlaces, IdStores, Library, Prefix, Process, Sched,
    SpawnError, Spawner, Start, pages, slot, store_id,
};
use aspis_startup_block::layout::{
    BLOCK, DEFAULT_STACK, ENVIRONMENT_BASE, IPC_BUFFER, LIBRARY_BASE, PROGRAM_BASE, STACK_GUARD,
    START_TOP, TCB_IPC_BUFFER, TP_END,
};
use aspis_startup_block::{Block, ID_OCTETS, ID_PRESENT, SelfRecord, Systype, spawn_prefix};
use common::{
    ALL, Cap, G, IMMUTABLE, Loc, Obj, Pages, R, Shared, TestPage, W, World, install, kind,
};

/// The spawner's fixed slots.
const EXE: u64 = 10;
const JOB: u64 = 11;
const MEMORY: u64 = 12;
const CALLER: u64 = 13;
const FAULT: u64 = 14;
const LIBRARY: u64 = 15;
const MEMORY_ENDPOINT: u64 = 17;
/// The process's session with its manager, and its badge.
const MANAGER: u64 = 19;
const MANAGER_BADGE: u64 = 0x5e55;
const LOG: u64 = 20;
const SVC: u64 = 21;

/// The scheduling controls of cores 0 and 1.
static CONTROLS: [SchedControl; 2] = [Object(16), Object(18)];

/// The executable's offset in its object: past two pages of something
/// else, as in the initial image.
const EXE_OFFSET: u64 = 0x2000;

/// The caller's thread's maximum controlled priority.
const CALLER_MCP: u8 = 200;

/// The canonical program, with nonzero octets past the data segment's
/// file data, in its last page, for the tail's zeroing (K66).
fn program() -> Vec<u8> {
    program_writer().build()
}

/// [`program`]'s writer, for the shapes that change it.
fn program_writer() -> Writer {
    let mut w = Writer::program();
    w.patch(layout::DATA + 0x40, &[0x33; 16]);
    w.patch(layout::DATA + 0xff0, &[0x44; 16]);
    w
}

/// A spawner's world: the model, its IPC buffer and window memory.
struct Env {
    world: Shared,
    _page: TestPage,
    window: Pages,
    blocks: Pages,
    exe: usize,
}

impl Env {
    /// A world with a spawner's fixed objects, and fresh memory of
    /// `2^bits` octets.
    fn new(bits: u8, file: &[u8]) -> Env {
        Env::with_window(bits, file, 16)
    }

    /// The same, with a window area of `window` pages.
    fn with_window(bits: u8, file: &[u8], window: usize) -> Env {
        let mut w = World::new();
        let mut data = vec![0u8; EXE_OFFSET as usize];
        data.extend_from_slice(file);
        data.resize(data.len().next_multiple_of(4096), 0);
        let pages = data.len() as u64 / 4096;
        let exe = w.fixed(
            EXE,
            Obj::Memory {
                pages,
                flags: IMMUTABLE | 1,
                data,
            },
            kind::MEMORY,
            R,
        );
        w.fixed(JOB, Obj::Job, kind::JOB, R);
        w.fixed(MEMORY, Obj::Untyped { bits }, kind::UNTYPED, ALL);
        let caller = common::ThreadState {
            mcp: CALLER_MCP,
            ..Default::default()
        };
        w.fixed(CALLER, Obj::Thread(caller), kind::THREAD, 0);
        w.fixed(FAULT, Obj::Endpoint, kind::ENDPOINT, W | G);
        let mut lib = vec![0u8; 2 * 4096];
        lib[4096..].fill(0xd4);
        w.fixed(
            LIBRARY,
            Obj::Memory {
                pages: 2,
                flags: IMMUTABLE | 1,
                data: lib,
            },
            kind::MEMORY,
            R,
        );
        w.fixed(16, Obj::SchedControl, kind::SCHED_CONTROL, 0);
        w.fixed(18, Obj::SchedControl, kind::SCHED_CONTROL, 0);
        w.fixed(MEMORY_ENDPOINT, Obj::Endpoint, kind::ENDPOINT, ALL);
        w.fixed(MANAGER, Obj::Endpoint, kind::ENDPOINT, W | G);
        w.badge(MANAGER, MANAGER_BADGE);
        w.fixed(LOG, Obj::Endpoint, kind::ENDPOINT, W | G);
        w.fixed(SVC, Obj::Endpoint, kind::ENDPOINT, ALL);
        w.owned.insert(MEMORY);
        w.seal();
        let world = Rc::new(RefCell::new(w));
        install(&world);
        Env {
            world,
            _page: TestPage::install(),
            window: Pages::new(window),
            blocks: Pages::new(2),
            exe,
        }
    }

    fn spawner(&mut self) -> Spawner<'static> {
        let s = SelfRecord {
            root_cnode: 1,
            radix: 8,
            guard_size: 56,
            guard: 0,
            address_space: 2,
            main_thread: 3,
            main_sc: 4,
            fault_endpoint: 0,
            manager_session: 0,
            first_free: 128,
        };
        let space = AddressSpace::from(idl_rt::kernel::Slot(common::SPACE));
        // SAFETY: the test's own host memory, which only the model's
        // mappings write, and which outlives the spawner.
        let window = unsafe { Area::new(space, self.window.base(), self.window.len()) };
        // SAFETY: as above.
        let blocks = unsafe { Area::new(space, self.blocks.base(), self.blocks.len()) };
        Spawner::new(Config {
            slots: Slots::from_self(&s).expect("a child's shape"),
            window: window.expect("aligned"),
            blocks: blocks.expect("aligned"),
            sched_control: &CONTROLS,
            fault_endpoint: Object(FAULT),
            library: Library {
                object: Object(LIBRARY),
                data_pages: 1,
                code_pages: 1,
            },
            cpu_features: FEATURES,
        })
    }

    fn w(&self) -> std::cell::RefMut<'_, World> {
        self.world.borrow_mut()
    }
}

fn begin(give_untyped: bool) -> Begin {
    Begin {
        executable: Executable {
            object: Object(EXE),
            offset: EXE_OFFSET,
            len: layout::LEN,
        },
        job: Job::from(idl_rt::kernel::Slot(JOB)),
        memory: Piece {
            slot: MEMORY,
            bits: 16,
        },
        caller_thread: Thread::from(idl_rt::kernel::Slot(CALLER)),
        memory_endpoint: Some(Endpoint::from(idl_rt::kernel::Slot(MEMORY_ENDPOINT))),
        manager_session: Some(Endpoint::from(idl_rt::kernel::Slot(MANAGER))),
        give_untyped,
        own_job: None,
    }
}

/// The spawner's own feature word, with a bit this version doesn't know:
/// the engine copies it whole.
const FEATURES: u64 = 1 | 1 << 40;

fn start() -> Start {
    Start {
        priority: 100,
        mcp: 150,
        sc: Sched {
            core: 1,
            budget: 1000,
            period: 10_000,
        },
        id: None,
        request_prefix: spawn_prefix(1),
    }
}

const ENVIRONMENT: &[u8] = b"PATH=/bin";

/// A whole spawn of the canonical program.
fn spawn(sp: &mut Spawner<'_>, b: Begin, st: Start) -> Result<Process, SpawnError> {
    let mut s = sp.begin(b)?;
    s.add(&[("log", LOG), ("svc", SVC)])?;
    s.environment(ENVIRONMENT)?;
    s.start(st)
}

/// The spawner's slots from its first free one that hold a capability.
fn spawner_held(w: &World) -> Vec<u64> {
    w.spawner
        .keys()
        .copied()
        .filter(|&a| a >= 128 && w.at(a).is_some())
        .collect()
}

/// The capability ids whose parent is the caller's memory.
fn memory_children(w: &World) -> usize {
    let m = w.at_id(MEMORY).expect("the memory");
    w.live().filter(|(_, c)| c.parent == Some(m)).count()
}

/// Nothing of a spawn is left: every object it made is gone, the caller's
/// memory has no children, the spawner's slots are free, and no window is
/// mapped.
fn assert_clean(w: &World, windows: usize) {
    assert_eq!(w.made().len(), 0, "objects left: {:?}", w.made());
    assert_eq!(memory_children(w), 0);
    assert_eq!(spawner_held(w), Vec::<u64>::new());
    assert_eq!(w.maps_in(w.own_space).len(), windows);
}

/// The memory object a child's mapping at `address` maps.
fn map_at(w: &World, space: usize, address: u64) -> common::Mapping {
    w.maps_in(space)
        .into_iter()
        .find(|m| m.address == address)
        .unwrap_or_else(|| panic!("no mapping at {address:#x}"))
}

fn le(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// The engine touches the IPC buffer through a window before it registers
/// it: the kernel refuses a page never touched with `not_resident` (kvm's
/// `buffer::check`), which the model checks with residency tracked. The
/// model also refuses an untouched page itself, so the check bites.
#[test]
fn the_ipc_buffer_is_touched_before_it_is_registered() {
    use aspis_rt::interfaces::thread::v1 as thread;
    use aspis_rt::kernel::Memory;
    use idl_rt::error::ErrorKind;
    use idl_rt::kernel::Slot;

    let file = program();
    let mut env = Env::new(16, &file);
    env.w().residency = true;
    let mut sp = env.spawner();
    let p = spawn(&mut sp, begin(true), start()).expect("spawned, residency tracked");
    {
        let w = env.w();
        let thread_obj = w.at(p.thread().address()).unwrap().obj;
        let Obj::Thread(t) = &w.objects[thread_obj] else {
            panic!("a thread")
        };
        let (ipc, _) = t.ipc.expect("registered");
        assert!(
            !w.lazy.contains(&(ipc, 0)),
            "the IPC buffer's page resident"
        );
        assert!(
            !w.lazy.is_empty(),
            "the stack's pages, never written, untouched"
        );
    }

    // A page no window wrote, mapped read-write in a thread's space.
    let mut w = env.w();
    let mem = w.object(Obj::Memory {
        pages: 1,
        flags: 1,
        data: vec![0; 4096],
    });
    w.lazy.insert((mem, 0));
    w.cap_at(Loc::Spawner(300), mem, kind::MEMORY, R | W, None);
    let other = w.fixed(301, Obj::AddressSpace, kind::ADDRESS_SPACE, ALL);
    let space_cap = w.at_id(301);
    w.fixed(
        302,
        Obj::Thread(common::ThreadState {
            space: space_cap,
            ..Default::default()
        }),
        kind::THREAD,
        ALL,
    );
    let cap = w.cap_at(Loc::Mapping, mem, kind::MEMORY, R, None);
    w.mappings.push(common::Mapping {
        space: other,
        address: 0x1000,
        object: mem,
        offset: 0,
        pages: 1,
        rights: R | W,
        cap,
        timeout: 0,
    });
    drop(w);
    let r = thread::Calls::set_ipc_buffer(
        &Thread::from(Slot(302)),
        Some(Memory::from(Slot(300)).slot()),
        0x1000,
    );
    assert!(
        matches!(
            r.as_ref().map_err(|e| &e.kind),
            Err(ErrorKind::App(thread::errors::Error::NotResident(_)))
        ),
        "{r:?}"
    );
}

#[test]
fn spawns_the_canonical_program() {
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    let p = spawn(&mut sp, begin(true), start()).expect("spawned");

    let mut w = env.w();
    // The memory has one child, the full-size untyped the spawn took.
    assert_eq!(memory_children(&w), 1);
    let thread_obj = w.at(p.thread().address()).unwrap().obj;
    let Obj::Thread(t) = w.objects[thread_obj].clone() else {
        panic!("a thread")
    };

    // K63: priorities against the caller's; K64: the SC bound and
    // configured.
    assert_eq!((t.mcp, t.priority), (150, 100));
    assert!(t.resumed);
    let sc = t.sc.expect("bound");
    assert!(matches!(
        w.objects[sc],
        Obj::SchedContext {
            configured: Some((1000, 10_000))
        }
    ));

    // The registers: x0 the block, the entry point, the stack's top.
    let r = t.registers.expect("written");
    assert_eq!(r.x[0], BLOCK);
    assert_eq!(r.pc, PROGRAM_BASE + layout::TEXT);
    assert_eq!(p.entry(), r.pc);
    assert_eq!(r.tpidr, 0);

    // The thread's spaces: its root CNode with a guard of 56.
    let cn_cap = w.cap(t.cnode.unwrap()).unwrap().clone();
    assert_eq!(cn_cap.guard, 56);
    let cnode = cn_cap.obj;
    let space = w.cap(t.space.unwrap()).unwrap().obj;

    // The child's slots (crate docs).
    let c = |s: u64| -> Cap {
        w.child(cnode, s)
            .unwrap_or_else(|| panic!("slot {s}"))
            .clone()
    };
    assert_eq!((c(1).kind, c(1).obj, c(1).guard), (kind::CNODE, cnode, 56));
    assert_eq!(
        (c(2).kind, c(2).obj, c(2).rights),
        (kind::ADDRESS_SPACE, space, R | W)
    );
    assert_eq!(
        (c(3).kind, c(3).obj, c(3).rights),
        (kind::THREAD, thread_obj, 0)
    );
    assert_eq!(
        (c(4).kind, c(4).obj, c(4).rights),
        (kind::SCHED_CONTEXT, sc, 0)
    );
    let fault_obj = w.at(FAULT).unwrap().obj;
    assert_eq!(
        (c(5).kind, c(5).obj, c(5).rights, c(5).badge),
        (kind::ENDPOINT, fault_obj, W | G, p.badge())
    );
    // The manager's session: its badge and its rights, as given (ADR 0072,
    // rule 5). It derives from the spawner's, whose revoke takes it.
    let manager = w.at(MANAGER).unwrap().clone();
    assert_eq!(
        (c(6).kind, c(6).obj, c(6).rights, c(6).badge),
        (kind::ENDPOINT, manager.obj, W | G, MANAGER_BADGE)
    );
    assert_eq!((manager.rights, manager.badge), (W | G, MANAGER_BADGE));
    assert_eq!(c(6).parent, w.at_id(MANAGER));
    assert_eq!((c(7).kind, c(7).rights), (kind::EVENTCOUNT, R));
    assert_eq!(c(8).obj, w.at(MEMORY_ENDPOINT).unwrap().obj);
    assert_eq!(c(16).obj, w.at(LOG).unwrap().obj);
    assert_eq!(c(16).rights, W | G);
    assert_eq!(c(17).obj, w.at(SVC).unwrap().obj);
    assert!(w.child(cnode, 18).is_none());
    // The fault binding is the badged endpoint.
    assert_eq!(w.cap(t.fault.unwrap()).unwrap().badge, p.badge());

    // K64: the untyped pieces fill the memory past the skeleton.
    let mut pieces = 0u64;
    let mut n = 0;
    for s in slot::FIRST_UNTYPED..slot::FIRST_FREE {
        if let Some(u) = w.child(cnode, s) {
            assert_eq!(s, slot::FIRST_UNTYPED + n);
            let Obj::Untyped { bits, .. } = w.objects[u.obj] else {
                panic!("untyped")
            };
            pieces += 1 << bits;
            n += 1;
        }
    }
    let skeleton = aspis_spawn::skeleton::watermark(
        aspis_spawn::skeleton::Records {
            segments: 2,
            environment: true,
        },
        8,
        16,
    )
    .unwrap();
    assert_eq!(pieces, (1 << 16) - skeleton.next_multiple_of(4096));
    assert!(n > 0);

    // The mappings (K66, K79): the read-only segments in place, the RELRO
    // page read-only, the data segment read-write.
    let exe = env.exe;
    let m = map_at(&w, space, PROGRAM_BASE);
    assert_eq!((m.object, m.offset, m.pages, m.rights), (exe, 2, 1, R));
    let m = map_at(&w, space, PROGRAM_BASE + layout::TEXT);
    assert_eq!((m.object, m.offset, m.pages, m.rights), (exe, 3, 1, R | 4));
    let relro = map_at(&w, space, PROGRAM_BASE + layout::RELRO);
    assert_ne!(relro.object, exe);
    assert_eq!(relro.rights, R, "RELRO read-only from the start");
    let data = map_at(&w, space, PROGRAM_BASE + layout::DATA);
    assert_eq!(data.rights, R | W);
    let lib = map_at(&w, space, LIBRARY_BASE);
    assert_eq!((lib.offset, lib.pages, lib.rights), (0, 1, R));
    let code = map_at(&w, space, LIBRARY_BASE + 4096);
    assert_eq!((code.offset, code.pages, code.rights), (1, 1, R | 4));
    let ipc = map_at(&w, space, IPC_BUFFER);
    assert_eq!(ipc.rights, R | W);
    assert_eq!(t.ipc, Some((ipc.object, IPC_BUFFER)));
    let block = map_at(&w, space, BLOCK);
    assert_eq!(block.rights, R);
    let envm = map_at(&w, space, ENVIRONMENT_BASE);
    assert_eq!(envm.rights, R);

    // The relocations, through the spawner's windows (K79).
    let relro_data = w.data(relro.object);
    assert_eq!(le(&relro_data, 0), PROGRAM_BASE + layout::TEXT);
    assert_eq!(le(&relro_data, 8), PROGRAM_BASE + layout::DATA);
    assert_eq!(relro_data[0x10..0x30], [0x11; 0x20]);
    let data_data = w.data(data.object);
    assert_eq!(le(&data_data, 0), PROGRAM_BASE + layout::RELRO);
    assert_eq!(data_data[8..16], [0x22; 8]);
    // The tail past the file data, zeroed (K66).
    assert!(data_data[0x10..].iter().all(|&o| o == 0));
    assert!(relro_data[0x800..].iter().all(|&o| o == 0));

    let main_stack = w
        .maps_in(space)
        .into_iter()
        .find(|m| m.address + m.pages * 4096 == r.sp)
        .expect("the stack");
    assert_eq!(main_stack.rights, R | W);

    // The environment.
    assert_eq!(&w.data(envm.object)[..ENVIRONMENT.len()], ENVIRONMENT);

    // The block (K65).
    let page = w.data(block.object);
    let b = Block::decode(&page).expect("a valid block");
    assert_eq!(b.cap("log"), Some(16));
    assert_eq!(b.cap("svc"), Some(17));
    assert_eq!(b.memory_endpoint, Some(slot::MEMORY_ENDPOINT));
    assert_eq!(b.self_.manager_session, slot::SESSION);
    assert_eq!(b.self_.root_cnode, 1);
    assert_eq!((b.self_.radix, b.self_.guard_size), (8, 56));
    assert_eq!(b.self_.first_free, 128);
    let u = b.untyped.expect("the pieces");
    assert_eq!(u.len(), n as usize);
    assert_eq!(u.iter().next().unwrap().0, slot::FIRST_UNTYPED);
    let e = b.environment.expect("the environment");
    assert_eq!(
        (e.address, e.length),
        (ENVIRONMENT_BASE, ENVIRONMENT.len() as u64)
    );
    assert!(!b.id.present);
    assert_eq!(b.id.eventcount, slot::ID_EVENTCOUNT);
    assert_eq!(b.main_thread.ipc_buffer, IPC_BUFFER);
    assert_eq!(b.main_thread.stack_base + b.main_thread.stack_size, r.sp);
    // The default stack, with its guard below it (K65), and the guard
    // pages of the start area, all unmapped.
    assert_eq!(b.main_thread.stack_size, DEFAULT_STACK);
    assert_eq!(b.main_thread.guard_size, STACK_GUARD);
    assert_eq!(
        (main_stack.address, main_stack.pages * 4096),
        (b.main_thread.stack_base, DEFAULT_STACK)
    );
    assert_start_area_guards(&w, space, &b);
    assert_eq!(b.image.base, PROGRAM_BASE);
    assert_eq!(b.library.base, LIBRARY_BASE);
    // 1.1's records (C19a): the caller's prefix, the spawner's feature
    // word, and no ranges, which only the root server gets (K91). And no
    // namespace, since the caller gave none (1.2).
    assert_eq!(b.minor, 2);
    assert!(b.namespace.is_none());
    assert_eq!(b.request_prefix, Some(*b"SPWN\0\0\0\x01"));
    assert_eq!(b.cpu_features, Some(FEATURES));
    assert!(b.ranges.is_none());

    // The thread-pointer area's control block (K65).
    let tp = map_at(&w, space, b.main_thread.thread_pointer);
    assert_eq!(tp.rights, R | W);
    let tp_data = w.data(tp.object);
    assert_eq!(le(&tp_data, 0), 0);
    assert_eq!(le(&tp_data, TCB_IPC_BUFFER as usize), IPC_BUFFER);

    // The spawner keeps the memory's child, the thread, the scheduling
    // context (K64), the eventcount and the address space, with every
    // right, a read-only copy of the executable's capability, its child,
    // and its window onto the block: nothing else (ADR 0061, rule 4).
    assert_eq!(spawner_held(&w).len(), 6);
    let own_sc = w.at(p.sched_context().address()).expect("the spawner's SC");
    assert_eq!((own_sc.kind, own_sc.obj), (kind::SCHED_CONTEXT, sc));
    assert_eq!(w.at(p.thread().address()).unwrap().rights, ALL);
    let own_space = w.at(p.address_space().address()).expect("the space");
    assert_eq!(
        (own_space.kind, own_space.obj, own_space.rights),
        (kind::ADDRESS_SPACE, space, ALL)
    );
    let exe = w.at(p.executable().address()).expect("the executable");
    assert_eq!((exe.kind, exe.obj, exe.rights), (kind::MEMORY, env.exe, R));
    assert_eq!(exe.parent, w.at_id(EXE));
    assert_eq!(p.executable_offset(), EXE_OFFSET);
    assert_eq!(p.own_job(), None);
    // Its code: the text segment, mapped in place from the executable.
    let code: Vec<_> = p.code().copied().collect();
    assert_eq!(code.len(), 1);
    let text = map_at(&w, space, code[0].address);
    assert_eq!(
        (text.object, text.offset, text.pages, text.rights),
        (env.exe, code[0].offset, code[0].pages, R | 4)
    );
    assert!(code[0].in_place);
    assert_eq!(w.maps_in(w.own_space).len(), 1);
    drop(w);

    // Teardown (K81): the child only; the caller's memory is free again.
    sp.teardown(p).expect("torn down");
    assert_clean(&env.w(), 0);
    assert!(matches!(env.w().objects[thread_obj], Obj::Destroyed));

    // And spawns again, from the same memory.
    let p = spawn(&mut sp, begin(true), start()).expect("spawned again");
    assert_eq!(p.badge(), 2);
    sp.teardown(p).expect("torn down");
    assert_clean(&env.w(), 0);
}

/// The end in two parts: the first half gives back what isn't the process's memory,
/// and the second all slots, once somebody else has ended the process's job.
#[test]
fn a_process_ends_in_two_parts() {
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    let slots = sp.slots().available();
    for round in 1..=3 {
        let p = spawn(&mut sp, begin(true), start()).expect("spawned");
        let thread = env.w().at(p.thread().address()).expect("its thread").obj;
        let held = spawner_held(&env.w()).len();

        let (done, remains) = sp.let_go(p);
        done.expect("let go");
        {
            let w = env.w();
            // The copy of the executable and the window are gone, and nothing of the
            // process is.
            assert_eq!(spawner_held(&w).len(), held - 1);
            assert_eq!(w.maps_in(w.own_space).len(), 0);
            assert!(matches!(w.objects[thread], Obj::Thread(_)));
        }

        // What the end of the job comes to.
        let memory = env.w().at_id(MEMORY).expect("the memory");
        env.w().revoke_cap(memory);
        assert!(matches!(env.w().objects[thread], Obj::Destroyed));
        sp.take_back(remains).expect("taken back");
        assert_clean(&env.w(), 0);
        assert_eq!(
            sp.slots().available(),
            slots,
            "slots are lost in round {round}"
        );
    }
}

/// A spawner may choose each process's badge.
#[test]
fn the_next_badge_is_the_spawners() {
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    let badge = 3 << 32 | 7;
    sp.set_next_badge(badge);
    let p = spawn(&mut sp, begin(false), start()).expect("spawned");
    assert_eq!(p.badge(), badge);
    {
        let w = env.w();
        let Obj::Thread(t) = &w.objects[w.at(p.thread().address()).unwrap().obj] else {
            panic!()
        };
        assert_eq!(w.cap(t.fault.unwrap()).unwrap().badge, badge);
    }
    sp.teardown(p).expect("torn down");
    // Without another, the count goes on from there.
    let p = spawn(&mut sp, begin(false), start()).expect("spawned again");
    assert_eq!(p.badge(), badge + 1);
    sp.teardown(p).expect("torn down");
    assert_clean(&env.w(), 0);
}

#[test]
fn writes_the_id_once() {
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(false), start()).expect("spawned");
    let id = [0x5a; 32];
    p.write_id(id, None).expect("written");
    assert_eq!(p.write_id(id, None), Err(IdError::Present));
    // The record changes once: a refused write leaves the prefix too.
    assert_eq!(p.write_id(id, Some(*b"another!")), Err(IdError::Present));
    {
        let mut w = env.w();
        let space = {
            let t = w.at(p.thread().address()).unwrap().obj;
            let Obj::Thread(t) = &w.objects[t] else {
                panic!()
            };
            w.cap(t.space.unwrap()).unwrap().obj
        };
        let block = map_at(&w, space, BLOCK);
        let page = w.data(block.object);
        let b = Block::decode(&page).expect("a valid block");
        assert!(b.id.present);
        assert_eq!(b.id.id, id);
        assert_eq!(b.request_prefix, Some(spawn_prefix(1)));
        // No untyped record without give_untyped.
        assert!(b.untyped.is_none());
        let ec = w.at(slot_of_eventcount(&w)).unwrap().obj;
        assert!(matches!(w.objects[ec], Obj::Eventcount { count: 1 }));
    }
    sp.teardown(p).expect("torn down");
    assert_clean(&env.w(), 0);

    // An ID given at start is present from the first instruction.
    let mut st = start();
    st.id = Some(id);
    let mut p = spawn(&mut sp, begin(false), st).expect("spawned");
    assert_eq!(p.write_id(id, None), Err(IdError::Present));
    sp.teardown(p).expect("torn down");

    // With a new prefix, as after the entropy gate: both are there, and the
    // rest of the block is as it was.
    let mut p = spawn(&mut sp, begin(false), start()).expect("spawned");
    let mut before = [0u8; 4096];
    assert!(p.block().read(0, &mut before));
    p.write_id(id, Some(*b"\x91random\x17")).expect("written");
    let mut after = [0u8; 4096];
    assert!(p.block().read(0, &mut after));
    let b = Block::decode(&after).expect("a valid block");
    assert_eq!((b.id.present, b.id.id), (true, id));
    assert_eq!(b.request_prefix, Some(*b"\x91random\x17"));
    let (id_at, prefix_at) = (b.id_offset(), b.request_prefix_offset().unwrap());
    for (i, (x, y)) in before.iter().zip(&after).enumerate() {
        let written = (id_at..id_at + 40).contains(&i) || (prefix_at..prefix_at + 8).contains(&i);
        assert!(written || x == y, "octet {i} changed");
    }
    sp.teardown(p).expect("torn down");
}

/// The stores of the ID and the prefix, in K67's order: a reader that sees
/// the present word sees the ID and the new prefix, and one that doesn't
/// sees a whole prefix, since it is one word.
#[test]
fn the_ids_stores_are_in_order() {
    #[derive(Debug, PartialEq)]
    enum Store {
        Plain(u64, Vec<u8>),
        Release(u64, u64),
    }
    struct Recorder(Vec<Store>);
    impl IdStores for Recorder {
        fn write(&mut self, offset: u64, octets: &[u8]) {
            self.0.push(Store::Plain(offset, octets.to_vec()));
        }
        fn store_release(&mut self, offset: u64, word: u64) {
            self.0.push(Store::Release(offset, word));
        }
    }
    let at = IdPlaces {
        id: 0x100,
        prefix: 0x200,
    };
    let id: [u8; 32] = core::array::from_fn(|i| i as u8);
    let octets = || Store::Plain(0x100 + ID_OCTETS as u64, id.to_vec());
    let present = || Store::Release(0x100 + ID_PRESENT as u64, 1);

    let mut r = Recorder(Vec::new());
    store_id(&mut r, at, &id, None);
    assert_eq!(r.0, [octets(), present()]);

    let mut r = Recorder(Vec::new());
    store_id(&mut r, at, &id, Some([1, 2, 3, 4, 5, 6, 7, 8]));
    // Little-endian, so the octets land in their order.
    let prefix = Store::Release(0x200, 0x0807_0605_0403_0201);
    assert_eq!(r.0, [octets(), prefix, present()]);
}

/// A process whose spawner gives it no manager session, and none of the
/// job's memory endpoint, finds the slots empty and SELF saying so.
#[test]
fn a_process_may_have_no_manager_session() {
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    let mut b = begin(true);
    (b.manager_session, b.memory_endpoint) = (None, None);
    let p = spawn(&mut sp, b, start()).expect("spawned");
    {
        let mut w = env.w();
        let Obj::Thread(t) = &w.objects[w.at(p.thread().address()).unwrap().obj] else {
            panic!("a thread")
        };
        let cnode = w.cap(t.cnode.unwrap()).unwrap().obj;
        let space = w.cap(t.space.unwrap()).unwrap().obj;
        assert!(w.child(cnode, slot::SESSION).is_none());
        assert!(w.child(cnode, slot::MEMORY_ENDPOINT).is_none());
        let at = map_at(&w, space, BLOCK).object;
        let page = w.data(at);
        let block = Block::decode(&page).expect("a valid block");
        assert_eq!(block.self_.manager_session, 0);
        assert_eq!(block.memory_endpoint, None);
    }
    sp.teardown(p).expect("torn down");
}

/// The spawner's eventcount slot.
fn slot_of_eventcount(w: &World) -> u64 {
    spawner_held(w)
        .into_iter()
        .find(|&a| w.at(a).unwrap().kind == kind::EVENTCOUNT)
        .expect("the eventcount")
}

#[test]
fn begin_refuses_before_any_retype() {
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    let retypes = |w: &World| {
        w.calls
            .iter()
            .filter(|c| c.interface == kind::UNTYPED)
            .count()
    };
    let mut try_begin = |b: Begin| sp.begin(b).map(|_| ()).unwrap_err();

    let mut b = begin(true);
    b.executable.offset = 0x100;
    assert_eq!(try_begin(b), SpawnError::BadRange);
    b.executable.offset = EXE_OFFSET;
    b.executable.len = 0;
    assert_eq!(try_begin(b), SpawnError::BadRange);
    b.executable.len = layout::LEN + 1;
    assert_eq!(try_begin(b), SpawnError::BadRange);
    b.executable.offset = 0x1000;
    b.executable.len = layout::LEN + 0x1000 + 1;
    assert_eq!(try_begin(b), SpawnError::BadRange);

    // Not an ELF file: the executable's first page holds zeros.
    let mut b = begin(true);
    b.executable.offset = 0;
    assert!(matches!(try_begin(b), SpawnError::BadExecutable(_)));

    // Too small for the skeleton.
    let mut b = begin(true);
    b.memory.bits = 14;
    assert_eq!(try_begin(b), SpawnError::MemoryTooSmall);
    b.memory.bits = 11;
    assert_eq!(try_begin(b), SpawnError::MemoryTooSmall);

    // Not the job's.
    env.w().owned.clear();
    assert_eq!(try_begin(begin(true)), SpawnError::NotJobMemory);
    env.w().owned.insert(MEMORY);

    // Mutable.
    if let Obj::Memory { flags, .. } = &mut env.w().objects[env.exe] {
        *flags &= !IMMUTABLE;
    }
    assert_eq!(try_begin(begin(true)), SpawnError::NotImmutable);
    // Immutable but pager-backed, kind 2 (K82).
    if let Obj::Memory { flags, .. } = &mut env.w().objects[env.exe] {
        *flags = IMMUTABLE | 2;
    }
    assert_eq!(try_begin(begin(true)), SpawnError::PagerBacked);
    if let Obj::Memory { flags, .. } = &mut env.w().objects[env.exe] {
        *flags = IMMUTABLE | 1;
    }

    assert_eq!(retypes(&env.w()), 0);
    assert_clean(&env.w(), 0);

    // The window area came back each time: a spawn still fits.
    let p = spawn(&mut sp, begin(true), start()).expect("spawned");
    sp.teardown(p).expect("torn down");
}

#[test]
fn memory_in_use_is_refused() {
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    // Something already made from the memory.
    let child = {
        let mut w = env.w();
        let m = w.at_id(MEMORY).unwrap();
        w.caps[m].as_mut().unwrap().watermark = 64;
        let o = w.object(Obj::Eventcount { count: 0 });
        w.cap_at(Loc::Spawner(250), o, kind::EVENTCOUNT, ALL, Some(m))
    };
    assert_eq!(
        sp.begin(begin(true)).map(|_| ()).unwrap_err(),
        SpawnError::MemoryInUse
    );
    {
        let w = env.w();
        assert_eq!(memory_children(&w), 1, "only what was there");
        assert_eq!(spawner_held(&w), vec![250]);
    }
    env.w().delete_cap(child);
    let p = spawn(&mut sp, begin(true), start()).expect("free again");
    sp.teardown(p).expect("torn down");
    assert_clean(&env.w(), 0);
}

/// The engine trusts the memory's stated size, since no kernel call
/// reports one (crate docs, "Begin"). A size above the true one finds no
/// room, as kmem's `TooBig` does in the kernel, and is reported as
/// `MemoryInUse` before anything is made. A size below it builds each
/// process in part of the memory, so a second spawn from the same memory
/// isn't detected: it is placed past the first, and one teardown leaves
/// the other's child.
#[test]
fn the_stated_size_is_trusted() {
    let file = program();
    let mut env = Env::new(17, &file);
    let mut sp = env.spawner();
    let mut above = begin(true);
    above.memory.bits = 18;
    assert_eq!(
        sp.begin(above).map(|_| ()).unwrap_err(),
        SpawnError::MemoryInUse
    );
    assert_clean(&env.w(), 0);
    let below = begin(true);
    assert_eq!(below.memory.bits, 16);
    let first = spawn(&mut sp, below, start()).expect("the first half");
    let second = spawn(&mut sp, below, start()).expect("the second half, undetected");
    assert_eq!(memory_children(&env.w()), 2);
    sp.teardown(first).expect("torn down");
    assert_eq!(memory_children(&env.w()), 1, "not free again");
    sp.teardown(second).expect("torn down");
    assert_clean(&env.w(), 0);
}

/// A copy of the memory marks its source capability full, and not the
/// copy (kcap's `insert_derived`, seL4's `setUntypedCapAsFull`): a spawn
/// from the source is refused and leaves both capabilities as they were;
/// a spawn from the copy succeeds, and its teardown leaves the copy free
/// again.
#[test]
fn memory_whose_copy_exists_is_refused() {
    use aspis_rt::interfaces::cnode::v1 as cnode;
    const COPY: u64 = 251;
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    cnode::Calls::copy(
        &aspis_rt::kernel::CNode::from(idl_rt::kernel::Slot(common::ROOT)),
        COPY,
        64,
        cnode::plain::SlotName {
            cnode: common::ROOT,
            index: MEMORY,
            depth: 64,
        },
        cnode::types::Rights(0xf),
    )
    .expect("copied");
    let caps = |w: &World| {
        let m = w.at(MEMORY).unwrap().clone();
        let c = w.at(COPY).unwrap().clone();
        ((m.watermark, m.parent), (c.watermark, c.parent))
    };
    let before = caps(&env.w());
    assert_eq!(before.0.0, 1 << 16, "the source is marked full");
    assert_eq!(before.1.0, 0, "the copy is not");
    env.w().calls.clear();
    assert_eq!(
        sp.begin(begin(true)).map(|_| ()).unwrap_err(),
        SpawnError::MemoryInUse
    );
    {
        let w = env.w();
        assert_eq!(caps(&w), before, "both capabilities unchanged");
        assert_eq!(memory_children(&w), 1, "the copy alone");
        assert_eq!(spawner_held(&w), vec![COPY]);
        assert_eq!(w.made().len(), 0);
        assert_eq!(w.maps_in(w.own_space).len(), 0);
    }

    // From the copy.
    env.w().owned.insert(COPY);
    let mut b = begin(true);
    b.memory.slot = COPY;
    let p = spawn(&mut sp, b, start()).expect("spawned from the copy");
    sp.teardown(p).expect("torn down");
    {
        let w = env.w();
        let copy = w.at_id(COPY).unwrap();
        assert!(!w.has_children(copy), "the copy is free again");
        assert_eq!(w.made().len(), 0);
        assert_eq!(spawner_held(&w), vec![COPY]);
    }

    // With the copy gone, the source is fresh again.
    let copy = env.w().at_id(COPY).unwrap();
    env.w().delete_cap(copy);
    let p = spawn(&mut sp, begin(true), start()).expect("spawned from the source");
    sp.teardown(p).expect("torn down");
    assert_clean(&env.w(), 0);
}

#[test]
fn priorities_above_the_callers_are_refused_after_the_retype() {
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    let mut st = start();
    st.mcp = CALLER_MCP + 1;
    assert_eq!(
        spawn(&mut sp, begin(true), st).unwrap_err(),
        SpawnError::McpAboveCaller
    );
    assert_clean(&env.w(), 0);
    let mut st = start();
    st.priority = CALLER_MCP + 1;
    assert_eq!(
        spawn(&mut sp, begin(true), st).unwrap_err(),
        SpawnError::PriorityAboveCaller
    );
    assert_clean(&env.w(), 0);
    let mut st = start();
    st.sc.core = 2;
    assert_eq!(
        spawn(&mut sp, begin(true), st).unwrap_err(),
        SpawnError::BadCore
    );
    assert_clean(&env.w(), 0);
    let p = spawn(&mut sp, begin(true), start()).expect("spawned");
    sp.teardown(p).expect("torn down");
}

#[test]
fn add_refuses_whole_calls() {
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    let names: Vec<String> = (0..63).map(|i| format!("c{i}")).collect();
    let mut s = sp.begin(begin(true)).expect("begun");
    assert_eq!(
        s.add(&[("ok", LOG), ("not ok", SVC)]),
        Err(SpawnError::BadName)
    );
    assert_eq!(s.add(&[("", LOG)]), Err(SpawnError::BadName));
    assert_eq!(
        s.add(&[("a", LOG), ("a", SVC)]),
        Err(SpawnError::DuplicateName)
    );
    s.add(&[("ok", LOG)])
        .expect("none of the refused call was kept");
    assert_eq!(s.add(&[("ok", SVC)]), Err(SpawnError::DuplicateName));
    let many: Vec<(&str, u64)> = names.iter().map(|n| (n.as_str(), SVC)).collect();
    s.add(&many).expect("64 in all");
    assert_eq!(
        s.add(&[("more", SVC)]),
        Err(SpawnError::TooManyCapabilities)
    );
    let p = s.start(start()).expect("spawned with 64");
    {
        let w = env.w();
        let t = w.at(p.thread().address()).unwrap().obj;
        let Obj::Thread(t) = &w.objects[t] else {
            panic!()
        };
        let cnode = w.cap(t.cnode.unwrap()).unwrap().obj;
        assert!(w.child(cnode, 79).is_some());
    }
    sp.teardown(p).expect("torn down");
    assert_clean(&env.w(), 0);
}

/// The namespace a caller gives, in any order, is the block's, in the order
/// of the prefixes' octets, with each capability where the child has it
/// (ADR 0078, rule 10).
#[test]
fn the_namespace_reaches_the_block() {
    let prefix = |path, cap, grant| Prefix { path, cap, grant };
    let long = [b"/".as_slice(), &[b'x'; 48]].concat();
    let paths: Vec<Vec<u8>> = (0..9).map(|i| format!("/{i}").into_bytes()).collect();
    let nine: Vec<Prefix> = paths.iter().map(|p| prefix(p, "log", false)).collect();
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    let mut s = sp.begin(begin(true)).expect("begun");
    let root = prefix(&b"/"[..], "names", true);
    assert_eq!(
        s.namespace(None, &[root]),
        Err(SpawnError::NoSuchCapability),
        "a prefix's capability is given first"
    );
    s.add(&[("log", LOG), ("names", SVC)]).expect("added");
    let tmp = prefix(b"/tmp", "log", false);
    let network = prefix(b"//", "names", true);
    s.namespace(Some(Systype::Posix), &[tmp, network, root])
        .expect("a namespace");

    // Each refusal leaves that one.
    for path in [&b""[..], b"tmp", b"/tmp/", b"/a/../b", b"///", &long] {
        let bad = [root, prefix(path, "log", false)];
        assert_eq!(s.namespace(None, &bad), Err(SpawnError::BadPrefix));
    }
    for (bad, want) in [
        (
            [root, prefix(b"/", "log", false)],
            SpawnError::DuplicatePrefix,
        ),
        (
            [root, prefix(b"/a", "lo", false)],
            SpawnError::NoSuchCapability,
        ),
        (
            [root, prefix(b"/a", "", false)],
            SpawnError::NoSuchCapability,
        ),
    ] {
        assert_eq!(s.namespace(None, &bad), Err(want));
    }
    assert_eq!(s.namespace(None, &nine), Err(SpawnError::TooManyPrefixes));

    // A capability named later changes no place.
    s.add(&[("aaa", SVC)]).expect("added");
    let p = s.start(start()).expect("spawned");
    let block_of = |w: &mut World, p: &Process| {
        let space = w.at(p.address_space().address()).unwrap().obj;
        let block = map_at(w, space, BLOCK);
        w.data(block.object)[..4096].to_vec()
    };
    let page = block_of(&mut env.w(), &p);
    let b = Block::decode(&page).expect("the block");
    assert_eq!(b.namespace.unwrap().systype, Some(Systype::Posix));
    let got: Vec<(&[u8], bool, u64)> = b.prefixes().map(|(p, a)| (p.path, p.grant, a)).collect();
    let (log, names) = (slot::FIRST_CAP, slot::FIRST_CAP + 1);
    assert_eq!(b.cap("names"), Some(names));
    assert_eq!(
        got,
        [
            (&b"/"[..], true, names),
            (b"//", true, names),
            (b"/tmp", false, log)
        ]
    );
    sp.teardown(p).expect("torn down");

    // Eight fit, and an empty table takes the namespace back.
    let mut s = sp.begin(begin(true)).expect("begun");
    s.add(&[("log", LOG)]).expect("added");
    s.namespace(None, &nine[..8]).expect("eight");
    let p = s.start(start()).expect("spawned");
    let page = block_of(&mut env.w(), &p);
    let b = Block::decode(&page).expect("the block");
    let n = b.namespace.unwrap();
    assert_eq!((n.len(), n.systype), (8, None));
    sp.teardown(p).expect("torn down");
    let mut s = sp.begin(begin(true)).expect("begun");
    s.add(&[("log", LOG)]).expect("added");
    s.namespace(None, &nine[..8]).expect("eight");
    s.namespace(Some(Systype::Native), &[]).expect("none");
    let p = s.start(start()).expect("spawned");
    let page = block_of(&mut env.w(), &p);
    assert!(Block::decode(&page).unwrap().namespace.is_none());
    sp.teardown(p).expect("torn down");
    assert_clean(&env.w(), 0);
}

#[test]
fn a_session_dropped_undoes_its_take() {
    let file = program();
    let mut env = Env::new(16, &file);
    let mut sp = env.spawner();
    let s = sp.begin(begin(true)).expect("begun");
    assert_eq!(memory_children(&env.w()), 1);
    drop(s);
    assert_clean(&env.w(), 0);
}

/// Checks that a spawn whose call `i` failed left nothing, but a window
/// whose unmap failed: it keeps its mapping and loses its pages. Only the
/// executable's can be left, since the spawn's revoke doesn't reach it;
/// every other window goes with its object. Then removes it, since the
/// next run's spawner has the same window area.
fn after_failure(env: &Env, i: usize) {
    let mut w = env.w();
    let unmap = w
        .calls
        .get(i)
        .is_some_and(|c| c.interface == kind::ADDRESS_SPACE);
    let left = w.maps_in(w.own_space);
    assert!(left.iter().all(|m| m.object == env.exe));
    assert_clean(&w, if unmap { left.len().min(1) } else { 0 });
    for m in left {
        w.delete_cap(m.cap);
    }
}

/// A small seeded generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The number of seeded runs: `n` per change, times `KSCHED_RUNS_SCALE`
/// if it is set.
fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    n.saturating_mul(scale)
}

/// Every call of a spawn failing in turn, then seeded spawns of random
/// shapes failing at a random call: each failure leaves nothing, and the
/// next spawn from the same memory succeeds.
#[test]
fn a_failure_at_any_call_leaves_nothing() {
    let file = program();
    let mut env = fail_each_call(&file);

    let mut rng = Rng(0xc17b_0004_5eed_0001);
    // The tables' sizes come from a generator of their own.
    let mut tables = Rng(0xc83b_0003_5eed_0001);
    let (mut succeeded, mut injected) = (0u64, 0u64);
    for run in 0..runs(200) {
        let bits = 15 + rng.below(6) as u8;
        let give = rng.below(2) == 0;
        let env_len = rng.below(3 * 4096) as usize;
        let ncaps = rng.below(4) as usize;
        let fail = rng.below(80) as usize;
        // Up to half of the memory.
        let table = 8 + tables.below(5).min(u64::from(bits) - 14) as u8;
        let mut w = env.w();
        let o = w.at(MEMORY).unwrap().obj;
        if let Obj::Untyped { bits: b, .. } = &mut w.objects[o] {
            *b = bits;
        }
        w.calls.clear();
        w.fail_at = Some((fail, common::NO_MEMORY));
        drop(w);
        let environment = vec![0x5e; env_len];
        let names = ["a", "b", "c", "d"];
        let mut b = begin(give);
        b.memory.bits = bits;
        let mut sp = env.spawner();
        let r = (|| {
            let mut s = sp.begin(b)?;
            s.set_table_bits(table)?;
            let caps: Vec<(&str, u64)> = names[..ncaps].iter().map(|&n| (n, LOG)).collect();
            s.add(&caps)?;
            s.environment(&environment)?;
            s.start(start())
        })();
        env.w().fail_at = None;
        let reached = fail < env.w().calls.len();
        // Whether the failed call was the full-size retype from the spawn
        // memory, the one whose "no memory" is `MemoryInUse`.
        let take = env.w().calls.get(fail).is_some_and(|c| {
            c.interface == untyped_v1::INTERFACE
                && c.method == untyped_v1::retype::INDEX
                && c.target == MEMORY
        });
        match r {
            Ok(p) => {
                assert!(!reached, "run {run}: failed call {fail} ignored");
                succeeded += 1;
                sp.teardown(p).expect("torn down");
            }
            // The injected status, as the call that met it reports it:
            // the full-size retype's as `MemoryInUse`, and only that one;
            // any other as the kernel's "no memory", by name or, for an
            // interface that doesn't list it, by its code.
            Err(e) if reached => {
                let debug = format!("{e:?}");
                if take {
                    assert_eq!(e, SpawnError::MemoryInUse, "run {run}: call {fail}");
                } else {
                    assert!(
                        e != SpawnError::MemoryInUse
                            && (debug.contains("NoMemory")
                                || debug.contains(&format!("code: {}, ", common::NO_MEMORY))),
                        "run {run}: call {fail} failed with no memory, but the spawn gave {e:?}"
                    );
                }
                injected += 1;
            }
            // Every shape drawn fits its memory, so a refusal the failure
            // didn't cause is the engine's error.
            Err(e) => panic!(
                "run {run}: bits {bits}, table {table}, environment {env_len}, {ncaps} names refused: {e:?}"
            ),
        }
        after_failure(&env, fail);
    }
    assert!(
        succeeded > 0 && injected > 0,
        "{succeeded} succeeded, {injected} failed"
    );
}

/// A larger capability table: every size, from what the CNode is to what the
/// process reads of it in its startup block. The process's slots stay where
/// they are, and only the free ones are more. What isn't a table's size, or
/// doesn't fit, is refused, and changes nothing.
#[test]
fn a_process_gets_the_table_its_spawner_chose() {
    use aspis_spawn::skeleton::TABLE_BITS;
    let file = program();
    let plan = aspis_elf::plan(&file).unwrap();
    let count = pages::count(&plan, &file).unwrap();
    let resize = |env: &Env, to: u8| {
        let mut w = env.w();
        let o = w.at(MEMORY).unwrap().obj;
        if let Obj::Untyped { bits, .. } = &mut w.objects[o] {
            *bits = to;
        }
    };
    let mut env = Env::new(16, &file);
    resize(&env, 18);
    let mut b = begin(true);
    b.memory.bits = 18;
    let mut sp = env.spawner();
    for table in TABLE_BITS {
        env.w().writable.clear();
        let mut s = sp.begin(b).unwrap();
        for bad in [0, 7, 13, 63, 64, 255] {
            assert_eq!(s.set_table_bits(bad), Err(SpawnError::BadTable));
        }
        s.set_table_bits(table).unwrap();
        s.add(&[("log", LOG)]).unwrap();
        let p = s.start(start()).expect("spawned");
        {
            let mut w = env.w();
            let t = w.at(p.thread().address()).unwrap().obj;
            let Obj::Thread(t) = &w.objects[t] else {
                panic!("a thread")
            };
            // The kernel looks addresses up through this one.
            let root = w.cap(t.cnode.unwrap()).unwrap().clone();
            let space = w.cap(t.space.unwrap()).unwrap().obj;
            let Obj::CNode { radix } = w.objects[root.obj] else {
                panic!("a CNode")
            };
            assert_eq!((radix, root.guard), (table, 64 - table));
            // Its own capability of itself is the same, so it names every
            // slot by its index too.
            let own = w.child(root.obj, slot::ROOT_CNODE).unwrap().clone();
            assert_eq!((own.obj, own.guard), (root.obj, root.guard));
            let last = (1 << table) - 1;
            for a in [16, slot::FIRST_FREE, last] {
                let at = w.walk(&own, a, 64, true).unwrap();
                assert_eq!(at, Loc::Child(root.obj, a));
            }
            assert!(w.walk(&own, last + 1, 64, true).is_err());
            assert_eq!(w.child(root.obj, 16).unwrap().obj, w.at(LOG).unwrap().obj);

            let block = map_at(&w, space, BLOCK);
            let page = w.data(block.object);
            let own = Block::decode(&page).unwrap().self_;
            assert_eq!((own.radix, own.guard_size), (table, 64 - table));
            let mut slots = Slots::from_self(&own).unwrap();
            assert_eq!(slots.available(), (1 << table) - slot::FIRST_FREE);
            assert_eq!(slots.alloc().unwrap().address, slot::FIRST_FREE);
            // The table takes the piece's memory, and no page of the job's.
            w.sync();
            assert_eq!(w.writable.len() as u64, count.written(0));
        }
        sp.teardown(p).expect("torn down");
        assert_clean(&env.w(), 0);
    }

    // 64 KiB holds a table of 1,024 slots and the rest, and none of 2,048.
    resize(&env, 16);
    b.memory.bits = 16;
    let mut s = sp.begin(b).unwrap();
    assert_eq!(s.set_table_bits(11), Err(SpawnError::MemoryTooSmall));
    s.set_table_bits(10).unwrap();
    assert_eq!(s.set_table_bits(12), Err(SpawnError::MemoryTooSmall));
    // The refusal left the size as it was.
    let p = s.start(start()).expect("spawned");
    let has = |r: u8| {
        let w = env.w();
        let is = |o: &Obj| matches!(o, Obj::CNode { radix } if *radix == r);
        w.made().iter().any(|(_, o)| is(o))
    };
    assert!(has(10) && !has(8) && !has(12));
    sp.teardown(p).expect("torn down");
    assert_clean(&env.w(), 0);
}

/// Fails each call of a spawn of `file` in turn: each failure leaves
/// nothing, and the next spawn from the same memory succeeds. Returns the
/// world.
fn fail_each_call(file: &[u8]) -> Env {
    let mut env = Env::new(16, file);
    let mut sp = env.spawner();
    let mut b = begin(true);
    b.executable.len = file.len() as u64;
    env.w().calls.clear();
    let p = spawn(&mut sp, b, start()).expect("spawned");
    let n = env.w().calls.len();
    sp.teardown(p).expect("torn down");
    assert!(n > 40, "{n} calls");
    for i in 0..n {
        // A failed unmap loses its window's pages, so each run has a
        // spawner of its own.
        let mut sp = env.spawner();
        {
            let mut w = env.w();
            w.calls.clear();
            w.fail_at = Some((i, common::INVALID_ARGUMENT));
        }
        let r = spawn(&mut sp, b, start());
        env.w().fail_at = None;
        r.map(|_| ()).expect_err("fails");
        after_failure(&env, i);
    }
    let mut sp = env.spawner();
    let p = spawn(&mut sp, b, start()).expect("spawned after");
    sp.teardown(p).expect("torn down");
    env
}

/// Every shape below, with a failure at each call: each leaves nothing.
#[test]
fn a_failure_at_any_call_leaves_nothing_in_every_shape() {
    for (name, file) in shapes() {
        eprintln!("{name}");
        fail_each_call(&file);
    }
}

// The shapes the engine loads differently (module docs).

/// Builds `w`, with `PT_PHDR` sized to its program headers.
fn build(mut w: Writer) -> Vec<u8> {
    let n = w.phdrs.len() as u64 * 56;
    let p = w.find(PT_PHDR);
    p.filesz = n;
    p.memsz = n;
    w.build()
}

/// Adds relocations to `w`'s table.
fn add_relas(w: &mut Writer, extra: &[Rela]) {
    w.relas.extend_from_slice(extra);
    let size = w.relas.len() as u64 * RELA_LEN;
    w.set_tag(DT_RELASZ, size);
}

/// Inserts `p` before the first program header that isn't a `PT_LOAD`
/// past the loads, keeping the loads sorted.
fn insert_after_loads(w: &mut Writer, p: Phdr) {
    let last = w.phdrs.iter().rposition(|h| h.kind == PT_LOAD).unwrap();
    w.phdrs.insert(last + 1, p);
}

/// [`program`] with a `PT_TLS` template.
fn tls_program(vaddr: u64, filesz: u64, memsz: u64, align: u64) -> Vec<u8> {
    let mut w = program_writer();
    // A template in the read-only segment, past the relocation table.
    w.patch(0x880, &[0x66; 16]);
    insert_after_loads(
        &mut w,
        Phdr {
            kind: PT_TLS,
            flags: PF_R,
            offset: vaddr,
            vaddr,
            filesz,
            memsz,
            align,
        },
    );
    build(w)
}

/// The data segment's memory runs two pages past its file page, and,
/// with `reloc`, a relocation writes into the first of them.
fn zero_pages_program(reloc: bool) -> Vec<u8> {
    let mut w = program_writer();
    w.load(3).memsz = 0x3000;
    if reloc {
        add_relas(
            &mut w,
            &[Rela::relative(layout::DATA + 0x1008, layout::TEXT)],
        );
    }
    build(w)
}

/// A fifth, writable segment with no file data, two pages, a relocation
/// into it; and a stack size.
fn bss_program() -> Vec<u8> {
    let mut w = program_writer();
    insert_after_loads(&mut w, Phdr::load(0x4000, 0, 0x2000, PF_R | PF_W));
    add_relas(&mut w, &[Rela::relative(0x4010, layout::DATA)]);
    w.find(PT_GNU_STACK).memsz = 0x4800;
    build(w)
}

/// The data segment folded into the RELRO segment, so RELRO is the first
/// of its two file pages, and a zero-filled page follows them.
fn relro_prefix_program() -> Vec<u8> {
    let mut w = program_writer();
    w.phdrs
        .retain(|p| !(p.kind == PT_LOAD && p.vaddr == layout::DATA));
    let relro = w.load(2);
    relro.filesz = 0x1010;
    relro.memsz = 0x2100;
    build(w)
}

/// The data segment dropped, and the RELRO segment's memory running a
/// page past its file page, RELRO covering both, with a relocation in the
/// zero-filled page.
fn relro_zero_program() -> Vec<u8> {
    let mut w = program_writer();
    w.phdrs
        .retain(|p| !(p.kind == PT_LOAD && p.vaddr == layout::DATA));
    w.load(2).memsz = 0x2000;
    w.find(PT_GNU_RELRO).memsz = 0x2000;
    build(w)
}

/// The read-only first segment with a zero-filled tail, and nonzero
/// octets in the file past its file data.
fn ro_tail_program() -> Vec<u8> {
    let mut w = program_writer();
    w.load(0).memsz = 0xb00;
    w.patch(0x950, &[0x55; 16]);
    build(w)
}

fn shapes() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("tls", tls_program(layout::DATA, 0x10, 0x28, 32)),
        (
            "tls of two pages",
            tls_program(layout::DATA, 0x10, 0x1800, 64),
        ),
        ("zero pages", zero_pages_program(true)),
        ("bss", bss_program()),
        ("relro prefix", relro_prefix_program()),
        ("relro zero", relro_zero_program()),
        ("read-only tail", ro_tail_program()),
    ]
}

/// A spawn of `file` with a window area of `window` pages: the world, the
/// spawner, the process, its address space's object and its block page.
fn spawn_shape(file: &[u8], window: usize) -> (Env, Spawner<'static>, Process, usize, Vec<u8>) {
    let mut env = Env::with_window(16, file, window);
    let mut sp = env.spawner();
    let mut b = begin(true);
    b.executable.len = file.len() as u64;
    let p = spawn(&mut sp, b, start()).expect("spawned");
    let space = {
        let w = env.w();
        let t = w.at(p.thread().address()).unwrap().obj;
        let Obj::Thread(t) = &w.objects[t] else {
            panic!("a thread")
        };
        w.cap(t.space.unwrap()).unwrap().obj
    };
    let block = {
        let mut w = env.w();
        let m = map_at(&w, space, BLOCK);
        w.data(m.object)
    };
    (env, sp, p, space, block)
}

/// Tears `p` down: nothing is left.
fn end(env: Env, mut sp: Spawner<'static>, p: Process) {
    sp.teardown(p).expect("torn down");
    assert_clean(&env.w(), 0);
}

/// Whether memory object `o` is anonymous and not a clone (the model's
/// flags: kind 1, no snapshot bit).
fn anonymous(w: &World, o: usize) -> bool {
    matches!(w.objects[o], Obj::Memory { flags: 1, .. })
}

/// A TLS case: vaddr, filesz, memsz, align, the template's offset from the
/// thread pointer, its thread-pointer pages, its octets as loaded.
type TlsCase = (u64, u64, u64, u64, u64, u64, Vec<u8>);

/// The main thread's TLS variant 1 block (K65): the thread control block,
/// then the template from the relocated image at `16 + ((vaddr - 16) mod
/// align)`, zeros to its memory size; and MAIN_THREAD's TLS fields.
#[test]
fn the_main_threads_tls_block_holds_the_relocated_template() {
    let base = PROGRAM_BASE;
    let mut relocated = (base + layout::RELRO).to_le_bytes().to_vec();
    relocated.extend_from_slice(&[0x22; 8]);
    let mut relro = (base + layout::DATA).to_le_bytes().to_vec();
    relro.extend_from_slice(&[0x11; 16]);
    // (vaddr, filesz, memsz, align, the template's offset from the thread
    // pointer, its thread-pointer pages, its octets as loaded).
    let cases: [TlsCase; 4] = [
        // In the data segment, a relocated word first; the vaddr a
        // multiple of 16 but not of 32.
        (layout::DATA, 0x10, 0x28, 32, 32, 1, relocated.clone()),
        // Partly in RELRO: a relocated word, then the segment's data; the
        // vaddr 8 past a multiple of 16.
        (layout::RELRO + 8, 0x18, 0x30, 16, 24, 1, relro),
        // In the read-only segment, mapped in place: from the file.
        (0x880, 0x10, 0x20, 8, 16, 1, vec![0x66; 16]),
        // A template of two pages' thread-pointer area.
        (layout::DATA, 0x10, 0x1800, 64, 64, 2, relocated),
    ];
    for (vaddr, filesz, memsz, align, offset, pages, template) in cases {
        assert_eq!(aspis_elf::tls_offset(vaddr, align), offset);
        let file = tls_program(vaddr, filesz, memsz, align);
        let (env, sp, p, space, page) = spawn_shape(&file, 16);
        let b = Block::decode(&page).expect("a valid block");
        let m = b.main_thread;
        assert_eq!(
            (m.tls_template, m.tls_filesz, m.tls_memsz, m.tls_align),
            (base + vaddr, filesz, memsz, align),
        );
        assert_eq!(m.thread_pointer % align.max(16), 0);
        {
            let mut w = env.w();
            let tp = map_at(&w, space, m.thread_pointer);
            assert_eq!((tp.pages, tp.rights), (pages, R | W));
            let d = w.data(tp.object);
            assert_eq!(le(&d, 0), 0);
            assert_eq!(le(&d, TCB_IPC_BUFFER as usize), IPC_BUFFER);
            let (o, f, e) = (offset as usize, filesz as usize, memsz as usize);
            assert!(d[16..o].iter().all(|&x| x == 0), "{vaddr:#x}");
            assert_eq!(d[o..o + f], template[..], "{vaddr:#x}");
            assert!(d[o + f..].iter().all(|&x| x == 0), "{vaddr:#x}");
            assert!(o + e <= d.len());
        }
        end(env, sp, p);
    }
}

/// Zero-filled pages past a clone are an anonymous object mapped after
/// it, with a window only when a relocation writes into them; begin's
/// count of the windows is exact.
#[test]
fn zero_filled_pages_past_a_clone() {
    let base = PROGRAM_BASE;
    // The executable's 4 pages, the thread-pointer area's, the IPC
    // buffer's, the two clones', the zero pages' 2 and the environment's.
    let file = zero_pages_program(true);
    {
        let mut env = Env::with_window(16, &file, 10);
        let mut sp = env.spawner();
        let mut s = sp.begin(begin(true)).expect("begun");
        assert_eq!(s.environment(ENVIRONMENT), Err(SpawnError::WindowTooSmall));
        drop(s);
        assert_clean(&env.w(), 0);
    }
    let (env, sp, p, space, _) = spawn_shape(&file, 11);
    {
        let mut w = env.w();
        let data = map_at(&w, space, base + layout::DATA);
        assert_eq!((data.pages, data.rights), (1, R | W));
        let zero = map_at(&w, space, base + layout::DATA + 0x1000);
        assert_eq!((zero.offset, zero.pages, zero.rights), (0, 2, R | W));
        assert_ne!(zero.object, data.object);
        assert!(anonymous(&w, zero.object));
        let d = w.data(zero.object);
        assert_eq!(le(&d, 8), base + layout::TEXT);
        assert!(d[..8].iter().chain(&d[16..]).all(|&x| x == 0));
    }
    end(env, sp, p);

    // With no relocation there, the zero pages need no window.
    let file = zero_pages_program(false);
    let (env, sp, p, _, _) = spawn_shape(&file, 9);
    end(env, sp, p);
}

/// The count of a spawn's pages ([`pages`]) against what the engine does,
/// for every shape and for environments of no page, one and two: the
/// windows it counts are the fewest the engine takes, and every page the
/// engine could write, the startup block's too, is counted once.
#[test]
fn the_page_count_is_what_the_engine_writes() {
    let mut files = shapes();
    files.push(("canonical", program()));
    files.push(("zero pages, no relocation", zero_pages_program(false)));
    files.push(("many loads", many_loads_program()));
    let environments: [&[u8]; 4] = [b"", ENVIRONMENT, &[b'a'; 4096], &[b'a'; 4097]];
    for (name, file) in &files {
        let plan = aspis_elf::plan(file).expect("a plan");
        let count = pages::count(&plan, file).expect("a count");
        let file_pages = (file.len() as u64).div_ceil(4096);
        for env_octets in environments {
            let what = format!("{name}, an environment of {}", env_octets.len());
            let octets = env_octets.len() as u64;
            let window = file_pages + count.windows(octets);
            let run = |window: u64| {
                let mut env = Env::with_window(17, file, window as usize);
                env.w().residency = true;
                let mut sp = env.spawner();
                let mut b = begin(true);
                b.memory.bits = 17;
                b.executable.len = file.len() as u64;
                let made = sp.begin(b).and_then(|mut s| {
                    s.environment(env_octets)?;
                    s.start(start())
                });
                (env, sp, made)
            };
            let (env, _, short) = run(window - 1);
            assert_eq!(short.err(), Some(SpawnError::WindowTooSmall), "{what}");
            assert_clean(&env.w(), 0);

            let (env, sp, made) = run(window);
            let p = made.unwrap_or_else(|e| panic!("{what}: {e:?}"));
            {
                let mut w = env.w();
                w.sync();
                assert_eq!(w.writable.len() as u64, count.written(octets), "{what}");
                assert!(w.dirty.is_subset(&w.writable), "{what}");
                // At least the IPC buffer, the thread-pointer area's first
                // page, the environment and the block.
                let least = 3 + pages::environment_pages(octets);
                assert!(w.dirty.len() as u64 >= least, "{what}: {:?}", w.dirty);
            }
            assert_eq!(
                count.needed(octets),
                count.written(octets) + pages::KERNEL_PAGES
            );
            end(env, sp, p);
        }
    }
}

/// Checks that nothing in `space` is mapped in the start area's guards
/// (K65; `aspis_startup_block::layout`): the main stack's guard of
/// [`STACK_GUARD`] below the stack, and the page above each of the stack,
/// the thread-pointer area, the IPC buffer and the block.
fn assert_start_area_guards(w: &World, space: common::ObjId, b: &Block) {
    let m = b.main_thread;
    let stack_top = m.stack_base + m.stack_size;
    let guards = [
        (
            "the stack's guard",
            m.stack_base - m.guard_size,
            m.stack_base,
        ),
        ("above the stack", stack_top, stack_top + 4096),
        ("above the thread-pointer area", TP_END, TP_END + 4096),
        ("above the IPC buffer", IPC_BUFFER + 4096, BLOCK),
        ("above the block", BLOCK + 4096, START_TOP),
    ];
    // The thread-pointer area starts right above the stack's guard page.
    assert_eq!(m.thread_pointer, stack_top + 4096);
    for (what, from, to) in guards {
        assert!(from < to, "{what}: an empty range");
        for map in w.maps_in(space) {
            let end = map.address + map.pages * 4096;
            assert!(
                end <= from || map.address >= to,
                "{what}, [{from:#x}, {to:#x}), holds a mapping at {:#x}",
                map.address
            );
        }
    }
}

/// A writable segment with no file data is all zero-filled pages, written
/// through a window for its relocation; and PT_GNU_STACK's size is the
/// stack's, rounded up to a page.
#[test]
fn a_segment_with_no_file_data_and_a_stack_size() {
    let base = PROGRAM_BASE;
    let (env, sp, p, space, page) = spawn_shape(&bss_program(), 16);
    {
        let mut w = env.w();
        let bss = map_at(&w, space, base + 0x4000);
        assert_eq!((bss.offset, bss.pages, bss.rights), (0, 2, R | W));
        assert!(anonymous(&w, bss.object));
        let d = w.data(bss.object);
        assert_eq!(le(&d, 0x10), base + layout::DATA);
        assert!(d[..0x10].iter().chain(&d[0x18..]).all(|&x| x == 0));

        let b = Block::decode(&page).expect("a valid block");
        assert_eq!(b.main_thread.stack_size, 0x5000);
        assert_eq!(b.main_thread.guard_size, STACK_GUARD);
        let stack = map_at(&w, space, b.main_thread.stack_base);
        assert_eq!((stack.pages, stack.rights), (5, R | W));
        assert_start_area_guards(&w, space, &b);
    }
    end(env, sp, p);
}

/// RELRO covering the first page of a clone: that page read-only, the
/// rest of the clone and its zero-filled page read-write, the tail past
/// the file data zeroed.
#[test]
fn relro_covering_part_of_a_clone() {
    let base = PROGRAM_BASE;
    let (env, sp, p, space, _) = spawn_shape(&relro_prefix_program(), 16);
    {
        let mut w = env.w();
        let ro = map_at(&w, space, base + layout::RELRO);
        let rw = map_at(&w, space, base + layout::DATA);
        let zero = map_at(&w, space, base + layout::DATA + 0x1000);
        assert_eq!((ro.offset, ro.pages, ro.rights), (0, 1, R));
        assert_eq!(
            (rw.object, rw.offset, rw.pages, rw.rights),
            (ro.object, 1, 1, R | W)
        );
        assert_eq!((zero.pages, zero.rights), (1, R | W));
        assert!(anonymous(&w, zero.object));
        let d = w.data(ro.object);
        assert_eq!(le(&d, 0), base + layout::TEXT);
        assert_eq!(le(&d, 0x1000), base + layout::RELRO);
        assert_eq!(d[0x1008..0x1010], [0x22; 8]);
        // The file's 0x33 and 0x44 past the file data, zeroed (K66).
        assert!(d[0x1010..].iter().all(|&x| x == 0));
    }
    end(env, sp, p);
}

/// RELRO reaching into a clone's zero-filled page: both read-only, the
/// relocation in the zero page written through the engine's window.
#[test]
fn relro_reaching_into_zero_filled_pages() {
    let base = PROGRAM_BASE;
    let (env, sp, p, space, _) = spawn_shape(&relro_zero_program(), 16);
    {
        let mut w = env.w();
        let clone = map_at(&w, space, base + layout::RELRO);
        let zero = map_at(&w, space, base + layout::DATA);
        assert_eq!((clone.pages, clone.rights), (1, R));
        assert_eq!((zero.pages, zero.rights), (1, R));
        assert!(anonymous(&w, zero.object));
        let d = w.data(zero.object);
        assert_eq!(le(&d, 0), base + layout::RELRO);
        assert!(d[8..].iter().all(|&x| x == 0));
    }
    end(env, sp, p);
}

/// A read-only segment with a zero-filled tail is cloned, its tail
/// zeroed, and mapped read-only.
#[test]
fn a_read_only_segment_with_a_zero_filled_tail() {
    let (env, sp, p, space, _) = spawn_shape(&ro_tail_program(), 16);
    {
        let mut w = env.w();
        let m = map_at(&w, space, PROGRAM_BASE);
        assert_ne!(m.object, env.exe);
        assert_eq!((m.pages, m.rights), (1, R));
        let d = w.data(m.object);
        assert_eq!(d[..4], *b"\x7fELF");
        assert!(d[0x900..].iter().all(|&x| x == 0));
    }
    end(env, sp, p);
}

/// [`program`] with 12 more writable segments, 16 loads in all, each with
/// a file page and a zero-filled page: two objects each (a clone and an
/// anonymous object), so a spawn holds and gives back over 40 slots.
fn many_loads_program() -> Vec<u8> {
    let mut w = program_writer();
    for k in 0..12 {
        let vaddr = 0x10_0000 + k * 0x2000;
        insert_after_loads(
            &mut w,
            Phdr {
                offset: layout::DATA,
                ..Phdr::load(vaddr, 0x10, 0x2000, PF_R | PF_W)
            },
        );
    }
    build(w)
}

/// A long-lived spawner loses no slot to a spawn of many segments, nor to
/// a refused one: every slot a spawn gives back is reused (aspis-rt's
/// `Slots`).
#[test]
fn a_spawner_loses_no_slot() {
    let file = many_loads_program();
    let mut env = Env::with_window(20, &file, 64);
    let mut sp = env.spawner();
    let mut b = begin(true);
    b.executable.len = file.len() as u64;
    b.memory.bits = 20;
    {
        let mut w = env.w();
        let o = w.at(MEMORY).unwrap().obj;
        if let Obj::Untyped { bits, .. } = &mut w.objects[o] {
            *bits = 20;
        }
    }
    let all = sp.slots().available();
    for round in 0..4 {
        env.w().calls.clear();
        let p = spawn(&mut sp, b, start()).expect("spawned");
        // Step 10 gave back many slots at once, out of order: more than the 32
        // that `Slots` had a list for before its bits covered every slot.
        let given_back = env
            .w()
            .calls
            .iter()
            .filter(|c| c.interface == cnode_v1::INTERFACE && c.method == cnode_v1::delete::INDEX)
            .count();
        assert!(given_back > 32, "{given_back}");
        sp.teardown(p).expect("torn down");
        assert_clean(&env.w(), 0);
        assert_eq!(sp.slots().available(), all, "round {round}");
        // A refused spawn, after its skeleton: priorities above the
        // caller's.
        let r = spawn(
            &mut sp,
            b,
            Start {
                mcp: CALLER_MCP + 1,
                ..start()
            },
        );
        assert_eq!(r.unwrap_err(), SpawnError::McpAboveCaller);
        assert_clean(&env.w(), 0);
        assert_eq!(sp.slots().available(), all, "round {round}, refused");
    }
}
