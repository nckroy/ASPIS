// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The spawn engine and aspis-rt's thread builder in the root server's
//! capability space (kernel specification, "What the root server
//! receives"), over the slots its start hands it, `Slots::from_self`: a
//! root CNode of radix 7 behind a 50-bit guard, the bridge in root slot
//! 34, and each slot named through the bridge, `(34 << 7) | r`, for an
//! invocation or a depth-64 destination, and `(root, r, 57)` for a CNode
//! operation. The model resolves every address as `kcap::lookup` does
//! ([`World::walk`]), so a call that names a slot the wrong way fails: a
//! root slot's own address `r << 7` as a destination, the bridged address
//! at depth 57, or a CNode invoked short of its last bits.
//!
//! A whole spawn, its teardown and a failure at each of its calls; a
//! thread made with `Builder::make`, bound and resumed, and a failure at
//! each of its calls. Residency is tracked, so the IPC buffer must be
//! touched before it is registered.

#![allow(clippy::result_large_err)]

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use aspis_elf::writer::{Writer, layout};
use aspis_rt::abi::{cnode_v1, untyped_v1};
use aspis_rt::kernel::{AddressSpace, Endpoint, Job, Object, SchedControl, Thread};
use aspis_rt::slots::Slots;
use aspis_rt::thread::Builder;
use aspis_rt::untyped::{Piece, Pool};
use aspis_rt::window::Area;
use aspis_spawn::{Begin, Config, Executable, Library, Process, Sched, SpawnError, Spawner, Start};
use aspis_startup_block::layout::{BLOCK, PROGRAM_BASE};
use aspis_startup_block::{SelfRecord, spawn_prefix};
use common::{
    ALL, G, IMMUTABLE, Obj, Pages, R, Shared, TestPage, ThreadState, W, World, bridged, install,
    kind,
};
use idl_rt::kernel::Slot;

/// The spawner's fixed objects, by root slot.
const EXE: u64 = 10;
const JOB: u64 = 11;
const MEMORY: u64 = 12;
const CALLER: u64 = 13;
const FAULT: u64 = 14;
const LIBRARY: u64 = 15;
const MEMORY_ENDPOINT: u64 = 17;
const MANAGER: u64 = 18;
const LOG: u64 = 20;
const SVC: u64 = 21;
/// SELF's main thread, whose maximum controlled priority the builder's
/// thread is checked against.
const MAIN_THREAD: u64 = 2;
/// An untyped piece for the thread builder's pool.
const PIECE: u64 = 24;

/// The scheduling controls of cores 0 and 1, through the bridge.
static CONTROLS: [SchedControl; 2] = [Object(bridged(22)), Object(bridged(23))];

const EXE_OFFSET: u64 = 0x2000;

/// The root server's SELF, as the kernel writes it (its build checks its
/// own against this table at compile time).
fn root_self() -> SelfRecord {
    let s = aspis_startup_block::root_server::self_record();
    assert_eq!(
        (s.root_cnode, s.main_thread, s.address_space, s.first_free),
        (bridged(1), MAIN_THREAD << 7, 3 << 7, 38 << 7)
    );
    s
}

/// The root server's world: its fixed objects in root slots, residency
/// tracked.
fn world(file: &[u8]) -> (Shared, usize) {
    let mut w = World::root_server();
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
    w.fixed(MEMORY, Obj::Untyped { bits: 16 }, kind::UNTYPED, ALL);
    let caller = ThreadState {
        mcp: 200,
        ..Default::default()
    };
    w.fixed(CALLER, Obj::Thread(caller.clone()), kind::THREAD, 0);
    w.fixed(MAIN_THREAD, Obj::Thread(caller), kind::THREAD, 0);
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
    w.fixed(22, Obj::SchedControl, kind::SCHED_CONTROL, 0);
    w.fixed(23, Obj::SchedControl, kind::SCHED_CONTROL, 0);
    w.fixed(MEMORY_ENDPOINT, Obj::Endpoint, kind::ENDPOINT, ALL);
    w.fixed(MANAGER, Obj::Endpoint, kind::ENDPOINT, W | G);
    w.badge(MANAGER, 0x5e55);
    w.fixed(LOG, Obj::Endpoint, kind::ENDPOINT, W | G);
    w.fixed(SVC, Obj::Endpoint, kind::ENDPOINT, ALL);
    w.fixed(PIECE, Obj::Untyped { bits: 16 }, kind::UNTYPED, ALL);
    w.owned.insert(bridged(MEMORY));
    w.residency = true;
    w.seal();
    let world = Rc::new(RefCell::new(w));
    install(&world);
    (world, exe)
}

/// A spawner over `start.slots`, as a root server makes one.
fn spawner(window: &mut Pages, blocks: &mut Pages) -> Spawner<'static> {
    let space = AddressSpace::from(Slot(root_self().address_space));
    // SAFETY: the test's own host memory, which only the model's mappings
    // write, and which outlives the spawner.
    let window = unsafe { Area::new(space, window.base(), window.len()) };
    // SAFETY: as above.
    let blocks = unsafe { Area::new(space, blocks.base(), blocks.len()) };
    Spawner::new(Config {
        slots: Slots::from_self(&root_self()).expect("the root server's shape"),
        window: window.expect("aligned"),
        blocks: blocks.expect("aligned"),
        sched_control: &CONTROLS,
        fault_endpoint: Object(bridged(FAULT)),
        library: Library {
            object: Object(bridged(LIBRARY)),
            data_pages: 1,
            code_pages: 1,
        },
        cpu_features: FEATURES,
    })
}

fn begin(len: u64) -> Begin {
    Begin {
        executable: Executable {
            object: Object(bridged(EXE)),
            offset: EXE_OFFSET,
            len,
        },
        job: Job::from(Slot(bridged(JOB))),
        memory: Piece {
            slot: bridged(MEMORY),
            bits: 16,
        },
        caller_thread: Thread::from(Slot(bridged(CALLER))),
        memory_endpoint: Some(Endpoint::from(Slot(bridged(MEMORY_ENDPOINT)))),
        manager_session: Some(Endpoint::from(Slot(bridged(MANAGER)))),
        give_untyped: true,
        own_job: None,
    }
}

/// The spawner's own feature word.
const FEATURES: u64 = 1;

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

fn spawn(sp: &mut Spawner<'_>, len: u64) -> Result<Process, SpawnError> {
    let mut s = sp.begin(begin(len))?;
    s.add(&[("log", bridged(LOG)), ("svc", bridged(SVC))])?;
    s.environment(b"PATH=/bin")?;
    s.start(start())
}

/// The root slots from SELF's first free one that hold a capability.
fn held(w: &World) -> Vec<u64> {
    (38..128)
        .filter(|&r| w.at_loc(common::Loc::Spawner(r)).is_some())
        .collect()
}

/// Nothing of a spawn or a thread is left: no object it made, no child of
/// the memory, no capability in the slots it took, no window.
fn assert_clean(w: &World) {
    assert_eq!(w.made().len(), 0, "objects left: {:?}", w.made());
    let m = w.at_id(bridged(MEMORY)).expect("the memory");
    assert_eq!(w.live().filter(|(_, c)| c.parent == Some(m)).count(), 0);
    assert_eq!(held(w), Vec::<u64>::new());
    assert_eq!(w.maps_in(w.own_space).len(), 0);
}

/// Every CNode operation names its slot from SELF's root CNode, at 57 bits
/// for a root slot or 64 through the bridge, or from a CNode the spawn
/// made, invoked through the bridge; every retype names SELF's root.
fn assert_names(w: &World) {
    for c in &w.calls {
        if c.interface == cnode_v1::INTERFACE {
            let target_root = c.target == bridged(1);
            assert!(
                (target_root && (c.input[1] == 57 || c.input[1] == 64))
                    || (!target_root && c.target >> 7 == common::BRIDGE),
                "{c:?}"
            );
        }
        if (c.interface, c.method) == (untyped_v1::INTERFACE, untyped_v1::retype::INDEX) {
            assert_eq!(c.input[2], bridged(1), "{c:?}");
        }
    }
}

#[test]
fn spawns_with_the_root_servers_slots() {
    let file = Writer::program().build();
    let (world, _exe) = world(&file);
    let _page = TestPage::install();
    let (mut window, mut blocks) = (Pages::new(16), Pages::new(2));
    let mut sp = spawner(&mut window, &mut blocks);
    let p = spawn(&mut sp, layout::LEN).expect("spawned");
    {
        let w = world.borrow();
        assert_names(&w);
        // The spawner's slots are root slots from 38, named through the
        // bridge.
        assert!(p.thread().address() >> 7 == common::BRIDGE);
        let thread_obj = w.at(p.thread().address()).expect("the thread").obj;
        let Obj::Thread(t) = &w.objects[thread_obj] else {
            panic!("a thread")
        };
        assert!(t.resumed);
        assert_eq!((t.mcp, t.priority), (150, 100));
        let r = t.registers.expect("written");
        assert_eq!((r.x[0], r.pc), (BLOCK, PROGRAM_BASE + layout::TEXT));
        // The child's root CNode, slot 5 its badged fault endpoint.
        let cn = w.cap(t.cnode.expect("a root")).expect("live").clone();
        assert_eq!((cn.kind, cn.guard), (kind::CNODE, 56));
        let fault = w.child(cn.obj, 5).expect("the fault endpoint");
        assert_eq!(fault.badge, p.badge());
        assert_eq!(fault.obj, w.at(bridged(FAULT)).unwrap().obj);
        // Slot 6 its session with the root server.
        let manager = w.child(cn.obj, 6).expect("the manager session");
        assert_eq!((manager.badge, manager.rights), (0x5e55, W | G));
        assert_eq!(manager.obj, w.at(bridged(MANAGER)).unwrap().obj);
        assert_eq!(
            w.child(cn.obj, 16).unwrap().obj,
            w.at(bridged(LOG)).unwrap().obj
        );
        assert!(!held(&w).is_empty());
    }

    // The caller's copy of the main thread, into a slot of the same.
    let dest = sp.slots().alloc().expect("a slot");
    assert_eq!((dest.index, dest.depth), (dest.address & 127, 57));
    p.give_main_thread(&dest).expect("given");
    {
        let w = world.borrow();
        let c = w.at(dest.address).expect("the copy");
        assert_eq!((c.kind, c.rights), (kind::THREAD, 0));
    }
    aspis_rt::interfaces::cnode::v1::Calls::delete(
        &aspis_rt::kernel::CNode::from(Slot(dest.root)),
        dest.index,
        dest.depth,
    )
    .expect("deleted");
    sp.slots().free(&dest);

    // Teardown revokes and deletes through the same names.
    sp.teardown(p).expect("torn down");
    assert_names(&world.borrow());
    assert_clean(&world.borrow());
}

#[test]
fn a_spawn_failing_at_any_call_leaves_nothing() {
    let file = Writer::program().build();
    let (world, _exe) = world(&file);
    let _page = TestPage::install();
    let (mut window, mut blocks) = (Pages::new(16), Pages::new(2));
    let mut sp = spawner(&mut window, &mut blocks);
    world.borrow_mut().calls.clear();
    let p = spawn(&mut sp, layout::LEN).expect("spawned");
    let n = world.borrow().calls.len();
    sp.teardown(p).expect("torn down");
    assert!(n > 40, "{n} calls");
    for i in 0..n {
        // A failed unmap loses its window's pages: a spawner of its own.
        let (mut window, mut blocks) = (Pages::new(16), Pages::new(2));
        let mut sp = spawner(&mut window, &mut blocks);
        {
            let mut w = world.borrow_mut();
            w.calls.clear();
            w.fail_at = Some((i, common::INVALID_ARGUMENT));
        }
        let r = spawn(&mut sp, layout::LEN);
        world.borrow_mut().fail_at = None;
        r.map(|_| ()).expect_err("fails");
        let mut w = world.borrow_mut();
        assert_names(&w);
        // A failed unmap leaves its window mapped; nothing else is left.
        let left: Vec<_> = w.maps_in(w.own_space);
        assert!(left.len() <= 1, "call {i}: {left:?}");
        for m in left {
            w.delete_cap(m.cap);
        }
        assert_clean(&w);
    }
}

/// The thread builder, over a window of the test's own memory, which only
/// the builder and the model's mappings write.
fn builder() -> (Builder, Pages) {
    let span = Builder::new(root_self(), 0).stack(8192).span();
    let mut win = Pages::new((span.expect("a span") / 4096) as usize);
    let b = Builder::new(root_self(), win.base())
        .stack(8192)
        .priority(9, 4);
    (b, win)
}

fn pool() -> Pool<4> {
    let mut p = Pool::new();
    assert!(p.add(bridged(PIECE), 16, false));
    p
}

#[test]
fn makes_a_thread_with_the_root_servers_slots() {
    let (world, _) = world(&Writer::program().build());
    let _page = TestPage::install();
    let (b, _win) = builder();
    let mut slots = Slots::from_self(&root_self()).unwrap();
    let mut pool = pool();
    // SAFETY: the window is the test's own memory, which only the builder
    // and the model's mappings write, and which outlives the thread.
    let made = unsafe { b.make(&mut pool, &mut slots, 0x40_1000, &[7]) }.expect("made");
    assert_eq!(
        (made.thread.address(), made.sc.address()),
        (bridged(38), bridged(39))
    );
    made.bind_and_resume().expect("resumed");
    let w = world.borrow();
    assert_names(&w);
    let Obj::Thread(t) = &w.objects[w.at(made.thread.address()).unwrap().obj] else {
        panic!("a thread")
    };
    // Its spaces are SELF's: the guarded root and the address space.
    let cn = w.cap(t.cnode.unwrap()).unwrap();
    assert_eq!((cn.obj, cn.guard), (0, 50));
    assert_eq!(w.cap(t.space.unwrap()).unwrap().obj, w.own_space);
    // The IPC buffer, registered once touched (residency tracked).
    let ipc = w.at(made.ipc.address()).unwrap().obj;
    assert_eq!(t.ipc, Some((ipc, made.ipc_buffer)));
    assert!(!w.lazy.contains(&(ipc, 0)));
    assert_eq!((t.mcp, t.priority), (4, 9));
    assert!(t.resumed && t.sc.is_some());
    let r = t.registers.unwrap();
    assert_eq!(
        (r.pc, r.sp, r.tpidr, r.x[0]),
        (0x40_1000, made.stack_top, made.thread_pointer, 7)
    );
}

#[test]
fn a_thread_failing_at_any_call_leaves_nothing() {
    let mut i = 0;
    loop {
        let (world, _) = world(&Writer::program().build());
        let _page = TestPage::install();
        let (b, _win) = builder();
        let mut slots = Slots::from_self(&root_self()).unwrap();
        let mut pool = pool();
        world.borrow_mut().fail_at = Some((i, common::INVALID_ARGUMENT));
        // SAFETY: as in `makes_a_thread_with_the_root_servers_slots`.
        let r = unsafe { b.make(&mut pool, &mut slots, 0x40_1000, &[]) };
        world.borrow_mut().fail_at = None;
        if r.is_ok() {
            assert!(i > 10, "{i} calls");
            break;
        }
        let w = world.borrow();
        assert_names(&w);
        assert_eq!(w.made().len(), 0, "call {i}: {:?}", w.made());
        assert_eq!(held(&w), Vec::<u64>::new(), "call {i}");
        assert_eq!(w.maps_in(w.own_space).len(), 0, "call {i}");
        drop(w);
        assert_eq!(slots.alloc().unwrap().address, bridged(38), "given back");
        i += 1;
    }
}
