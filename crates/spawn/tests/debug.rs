// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A job of the process's own, and the manager's side of a debug session
//! (`aspis_spawn::debug`; ADR 0061, rule 4; kernel specification K71),
//! against the model of the kernel (`common`): begin's checks of the own
//! job; the refusal of every debug function for a process without one;
//! what attach records, its private clone and its refusals; the copies;
//! detach's eight steps, in order, and what they leave.

#![allow(clippy::result_large_err)]

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use aspis_elf::writer::{Writer, layout};
use aspis_interfaces::aspis::kernel::thread::v1 as thread;
use aspis_rt::abi::{address_space_v1, cnode_v1, job_v1, memory_v1, thread_v1};
use aspis_rt::kernel::{AddressSpace, Endpoint, Job, Object, SchedControl, Thread};
use aspis_rt::slots::Slots;
use aspis_rt::untyped::Piece;
use aspis_rt::window::Area;
use aspis_spawn::debug::{self, AttachError, DebugError, Handlers};
use aspis_spawn::{Begin, Config, Executable, Library, Process, Sched, SpawnError, Spawner, Start};
use aspis_startup_block::{SelfRecord, spawn_prefix};
use common::{
    ALL, G, IMMUTABLE, JobModel, Loc, Obj, ObjId, Pages, R, Shared, TestPage, ThreadState, W,
    World, install, kind,
};
use idl_rt::kernel::Slot;

/// The spawner's fixed slots.
const EXE: u64 = 10;
const JOB: u64 = 11;
const MEMORY: u64 = 12;
const CALLER: u64 = 13;
const FAULT: u64 = 14;
const LIBRARY: u64 = 15;
/// The process's own job, a child job of the spawner's.
const OWN: u64 = 19;
/// More untyped memory of the own job: a second spawn's, and the clone's.
const MEMORY2: u64 = 20;
const CLONE_MEMORY: u64 = 21;
/// Untyped memory of another job.
const OTHER_MEMORY: u64 = 22;

static CONTROLS: [SchedControl; 2] = [Object(16), Object(18)];

const EXE_OFFSET: u64 = 0x2000;

/// Map rights.
const X: u8 = 4;

/// A spawner's world with a job of the process's own.
struct Env {
    world: Shared,
    _page: TestPage,
    window: Pages,
    blocks: Pages,
    exe: ObjId,
    own: ObjId,
}

impl Env {
    fn new(file: &[u8]) -> Env {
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
        let spawner_job = w.fixed(JOB, Obj::Job, kind::JOB, R);
        w.fixed(MEMORY, Obj::Untyped { bits: 16 }, kind::UNTYPED, ALL);
        w.fixed(MEMORY2, Obj::Untyped { bits: 16 }, kind::UNTYPED, ALL);
        w.fixed(CLONE_MEMORY, Obj::Untyped { bits: 12 }, kind::UNTYPED, ALL);
        w.fixed(OTHER_MEMORY, Obj::Untyped { bits: 12 }, kind::UNTYPED, ALL);
        let caller = ThreadState {
            mcp: 200,
            job: Some(spawner_job),
            join: 1,
            resumed: true,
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
        let own = w.fixed(OWN, Obj::Job, kind::JOB, ALL);
        // The spawner's job holds the spawner's thread and memory of its
        // own; the own job, its child, holds the process's pieces.
        w.jobs.insert(
            spawner_job,
            JobModel {
                memory: [OTHER_MEMORY].into(),
                holds_caller: true,
                next_join: 1,
                ..Default::default()
            },
        );
        w.jobs.insert(
            own,
            JobModel {
                memory: [MEMORY, MEMORY2, CLONE_MEMORY].into(),
                parent: Some(spawner_job),
                ..Default::default()
            },
        );
        w.seal();
        let world = Rc::new(RefCell::new(w));
        install(&world);
        Env {
            world,
            _page: TestPage::install(),
            window: Pages::new(16),
            blocks: Pages::new(2),
            exe,
            own,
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
        let space = AddressSpace::from(Slot(common::SPACE));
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

    /// Adds a thread to the own job, in `state`, with a capability that
    /// keeps it alive and lies in no slot.
    fn add_thread(&self, state: ThreadState) -> ObjId {
        let mut w = self.w();
        let m = w.jobs.get_mut(&self.own).unwrap();
        m.next_join += 1;
        let join = m.next_join;
        let o = w.object(Obj::Thread(ThreadState {
            job: Some(self.own),
            join,
            resumed: true,
            ..state
        }));
        w.cap_at(Loc::Binding(o), o, kind::THREAD, ALL, None);
        o
    }

    fn thread(&self, o: ObjId) -> ThreadState {
        match &self.w().objects[o] {
            Obj::Thread(t) => t.clone(),
            other => panic!("not a thread: {other:?}"),
        }
    }

    fn stopped(&self) -> bool {
        self.w().jobs[&self.own].stopped
    }
}

/// The canonical program, executable text and all.
fn program() -> Vec<u8> {
    Writer::program().build()
}

fn begin(memory: u64, own_job: Option<u64>) -> Begin {
    Begin {
        executable: Executable {
            object: Object(EXE),
            offset: EXE_OFFSET,
            len: layout::LEN,
        },
        job: Job::from(Slot(JOB)),
        memory: Piece {
            slot: memory,
            bits: 16,
        },
        caller_thread: Thread::from(Slot(CALLER)),
        memory_endpoint: None,
        manager_session: None,
        give_untyped: false,
        own_job: own_job.map(|j| Job::from(Slot(j))),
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

fn spawn(sp: &mut Spawner<'_>, b: Begin) -> Result<Process, SpawnError> {
    sp.begin(b)?.start(start())
}

/// The spawner's slots from its first free one that hold a capability.
fn held(w: &World) -> Vec<u64> {
    w.spawner
        .keys()
        .copied()
        .filter(|&a| a >= 128 && w.at(a).is_some())
        .collect()
}

const CLONE_PIECE: Piece = Piece {
    slot: CLONE_MEMORY,
    bits: 12,
};

/// The process's main thread's object.
fn main_thread(w: &World, p: &Process) -> ObjId {
    w.at(p.thread().address()).unwrap().obj
}

/// The process's address space's object.
fn space_of(w: &World, p: &Process) -> ObjId {
    w.at(p.address_space().address()).unwrap().obj
}

/// The calls made, as (interface, method), with the listings' slot
/// deletions left out.
fn calls(w: &World) -> Vec<(u16, u16)> {
    w.calls
        .iter()
        .map(|c| (c.interface, c.method))
        .filter(|&c| c != (cnode_v1::INTERFACE, cnode_v1::delete::INDEX))
        .collect()
}

const STOP: (u16, u16) = (job_v1::INTERFACE, job_v1::stop::INDEX);
const RESUME_JOB: (u16, u16) = (job_v1::INTERFACE, job_v1::resume::INDEX);
const OWNS: (u16, u16) = (job_v1::INTERFACE, job_v1::owns::INDEX);
const LIST_THREADS: (u16, u16) = (job_v1::INTERFACE, job_v1::list_threads::INDEX);
const READ_STATE: (u16, u16) = (thread_v1::INTERFACE, thread_v1::read_state::INDEX);
const LIST: (u16, u16) = (address_space_v1::INTERFACE, address_space_v1::list::INDEX);
const UNMAP: (u16, u16) = (address_space_v1::INTERFACE, address_space_v1::unmap::INDEX);
const CLONE: (u16, u16) = (memory_v1::INTERFACE, memory_v1::clone::INDEX);
const MAP: (u16, u16) = (memory_v1::INTERFACE, memory_v1::map::INDEX);

/// A refused attach's error, which must give no session back: a refusal,
/// or a failure whose undo worked, leaves nothing.
fn no_session(e: AttachError) -> DebugError {
    assert!(e.session.is_none(), "a session left by {:?}", e.error);
    e.error
}
const SET_ENDPOINT: (u16, u16) = (thread_v1::INTERFACE, thread_v1::set_endpoint::INDEX);
const CANCEL: (u16, u16) = (thread_v1::INTERFACE, thread_v1::cancel::INDEX);
const UNSET: (u16, u16) = (thread_v1::INTERFACE, thread_v1::unset_breakpoint::INDEX);
const STEPPING: (u16, u16) = (
    thread_v1::INTERFACE,
    thread_v1::configure_single_stepping::INDEX,
);
const RESUME: (u16, u16) = (thread_v1::INTERFACE, thread_v1::resume::INDEX);
const REVOKE: (u16, u16) = (cnode_v1::INTERFACE, cnode_v1::revoke::INDEX);

/// Begin's checks of the own job: its memory, and that it holds no thread
/// and no child; each refusal leaves nothing.
#[test]
fn begin_checks_the_own_job() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let clean = |env: &Env| {
        let w = env.w();
        assert_eq!(w.made().len(), 0, "objects left: {:?}", w.made());
        assert_eq!(held(&w), Vec::<u64>::new());
    };

    // Memory of the spawner's job, but not of the own job.
    let jobs = |env: &Env| {
        let w = env.w();
        let spawner = w.at(JOB).unwrap().obj;
        (spawner, env.own)
    };
    let (spawner, own) = jobs(&env);
    env.w().jobs.get_mut(&own).unwrap().memory.remove(&MEMORY);
    env.w()
        .jobs
        .get_mut(&spawner)
        .unwrap()
        .memory
        .insert(MEMORY);
    let r = spawn(&mut sp, begin(MEMORY, Some(OWN)));
    assert_eq!(r.unwrap_err(), SpawnError::NotJobMemory);
    assert!(
        env.w()
            .calls
            .iter()
            .filter(|c| (c.interface, c.method) == OWNS)
            .count()
            == 2,
        "the spawner's job's check passed, the own job's refused"
    );
    clean(&env);
    env.w()
        .jobs
        .get_mut(&spawner)
        .unwrap()
        .memory
        .remove(&MEMORY);
    env.w().jobs.get_mut(&own).unwrap().memory.insert(MEMORY);

    // A job with a child.
    env.w().jobs.get_mut(&env.own).unwrap().children = vec![1];
    let r = spawn(&mut sp, begin(MEMORY, Some(OWN)));
    assert_eq!(r.unwrap_err(), SpawnError::OwnJobInUse);
    clean(&env);
    env.w().jobs.get_mut(&env.own).unwrap().children.clear();

    // The spawner's own job, which holds the spawner's thread.
    let r = spawn(&mut sp, begin(MEMORY, Some(JOB)));
    assert_eq!(r.unwrap_err(), SpawnError::OwnJobInUse);
    clean(&env);

    // A job of its own: the spawner keeps a copy of its capability.
    let p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    {
        let w = env.w();
        let j = w
            .at(p.own_job().unwrap().address())
            .expect("the job's copy");
        assert_eq!((j.kind, j.obj, j.rights), (kind::JOB, env.own, R | W));
        assert_eq!(j.parent, w.at_id(OWN));
        // Its main thread is the job's.
        let t = main_thread(&w, &p);
        let Obj::Thread(t) = &w.objects[t] else {
            unreachable!()
        };
        assert_eq!(t.job, Some(env.own));
    }

    // A second spawn into it: its main thread is there.
    let r = spawn(&mut sp, begin(MEMORY2, Some(OWN)));
    assert_eq!(r.unwrap_err(), SpawnError::OwnJobInUse);

    // Teardown deletes every copy the spawner kept.
    sp.teardown(p).expect("torn down");
    clean(&env);
}

/// Every debug function refuses a process without a job of its own.
#[test]
fn every_debug_function_needs_an_own_job() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, None)).expect("spawned");
    env.w().calls.clear();
    assert_eq!(debug::stop(&p), Err(DebugError::NoOwnJob));
    assert_eq!(debug::resume(&p), Err(DebugError::NoOwnJob));
    let r = debug::threads(&p, sp.slots(), |_, _| Ok(()));
    assert_eq!(r, Err(DebugError::NoOwnJob));
    let r = debug::attach(&mut p, sp.slots(), None).map_err(no_session);
    assert_eq!(r.unwrap_err(), DebugError::NoOwnJob);
    let r = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).map_err(no_session);
    assert_eq!(r.unwrap_err(), DebugError::NoOwnJob);
    assert_eq!(calls(&env.w()), vec![], "a refusal makes no call");
    sp.teardown(p).expect("torn down");
}

/// Stop and resume are the own job's, and the threads listing pages
/// through every thread, yielding each with every right and its address
/// space, and leaves no slot behind.
#[test]
fn stops_and_lists_the_own_jobs_threads() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    debug::stop(&p).expect("stopped");
    assert!(env.stopped());
    debug::resume(&p).expect("resumed");
    assert!(!env.stopped());

    // Twenty more threads: two pages.
    let extra: Vec<ObjId> = (0..20)
        .map(|_| env.add_thread(ThreadState::default()))
        .collect();
    let before = held(&env.w());
    let main = main_thread(&env.w(), &p);
    let space = space_of(&env.w(), &p);
    env.w().calls.clear();
    let mut seen = Vec::new();
    debug::threads(&p, sp.slots(), |l, _| {
        let w = env.w();
        let t = w.at(l.thread.address()).expect("yielded");
        assert_eq!((t.kind, t.rights), (kind::THREAD, ALL));
        let o = t.obj;
        if o == main {
            let s = w.at(l.space.expect("a space").address()).expect("yielded");
            assert_eq!((s.kind, s.obj), (kind::ADDRESS_SPACE, space));
        } else {
            assert_eq!(l.space, None);
        }
        seen.push((l.join, o));
        Ok(())
    })
    .expect("listed");
    let objs: Vec<ObjId> = seen.iter().map(|&(_, o)| o).collect();
    let mut want = vec![main];
    want.extend(&extra);
    assert_eq!(objs, want);
    let pages = env
        .w()
        .calls
        .iter()
        .filter(|c| (c.interface, c.method) == LIST_THREADS)
        .count();
    assert_eq!(pages, 2);
    assert_eq!(held(&env.w()), before, "the yields are gone");

    // A visitor's error ends the listing, and still leaves no slot.
    let r = debug::threads(&p, sp.slots(), |_, _| Err(DebugError::SessionFull));
    assert_eq!(r, Err(DebugError::SessionFull));
    assert_eq!(held(&env.w()), before);
    sp.teardown(p).expect("torn down");
}

/// Attach without clone memory stops the job, records the threads that
/// are suspended or have a fault delivered, and resumes it.
#[test]
fn attach_records_suspended_and_faulted_threads() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    let suspended = env.add_thread(ThreadState {
        suspended: true,
        ..Default::default()
    });
    let delivered = env.add_thread(ThreadState {
        fault_out: 2,
        ..Default::default()
    });
    env.add_thread(ThreadState {
        fault_out: 1,
        ..Default::default()
    });
    let before = held(&env.w());
    env.w().calls.clear();
    let s = debug::attach(&mut p, sp.slots(), None).expect("attached");
    let (sj, dj) = (env.thread(suspended).join, env.thread(delivered).join);
    assert_eq!(s.suspended_at_attach(), &[sj]);
    assert_eq!(s.delivered_at_attach(), &[dj]);
    assert!(!s.writes());
    assert!(!env.stopped(), "resumed");
    assert_eq!(
        calls(&env.w()),
        vec![
            STOP,
            LIST_THREADS,
            READ_STATE,
            READ_STATE,
            READ_STATE,
            READ_STATE,
            RESUME_JOB
        ]
    );
    assert_eq!(held(&env.w()), before, "the yields are gone");

    // One session a process.
    let r = debug::attach(&mut p, sp.slots(), None).map_err(no_session);
    assert_eq!(r.unwrap_err(), DebugError::Attached);
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    // Detach left the recorded thread suspended.
    assert!(env.thread(suspended).suspended);
    let s = debug::attach(&mut p, sp.slots(), None).expect("attached again");
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    sp.teardown(p).expect("torn down");
}

/// More than 32 threads to record is refused, and the job resumed, with
/// nothing left.
#[test]
fn attach_records_at_most_32() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    for _ in 0..33 {
        env.add_thread(ThreadState {
            suspended: true,
            ..Default::default()
        });
    }
    let before = held(&env.w());
    env.w().calls.clear();
    let r = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).map_err(no_session);
    assert_eq!(r.unwrap_err(), DebugError::SessionFull);
    assert!(!env.stopped(), "resumed");
    assert_eq!(held(&env.w()), before);
    let w = env.w();
    assert!(!w.calls.iter().any(|c| (c.interface, c.method) == CLONE));
}

/// Attach's private clone: the code mapping is the clone's, made from the
/// spawner's executable copy with the own job's memory, read-only and
/// executable with the original's fetch timeout; the copies; and detach's
/// eight steps, in order, put everything back.
#[test]
fn attach_swaps_the_code_and_detach_puts_it_back() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    let code = *p.code().next().expect("text");
    let space = space_of(&env.w(), &p);
    // A fetch timeout of the original's own, which the clone keeps.
    {
        let mut w = env.w();
        let m = w
            .mappings
            .iter_mut()
            .find(|m| m.space == space && m.address == code.address)
            .unwrap();
        m.timeout = 77;
    }
    let original = env
        .w()
        .maps_in(space)
        .into_iter()
        .find(|m| m.address == code.address)
        .unwrap();
    let before = held(&env.w());
    env.w().calls.clear();

    let mut s = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).expect("attached");
    assert_eq!(
        calls(&env.w()),
        vec![
            OWNS,
            STOP,
            LIST_THREADS,
            READ_STATE,
            LIST,
            CLONE,
            UNMAP,
            MAP,
            RESUME_JOB
        ]
    );
    let clone = {
        let w = env.w();
        let c = w
            .calls
            .iter()
            .find(|c| (c.interface, c.method) == CLONE)
            .unwrap();
        // From the spawner's own copy, with the own job's memory, over the
        // whole mapping.
        assert_eq!(c.target, p.executable().address());
        assert_eq!(&c.input[..3], &[CLONE_MEMORY, code.offset, code.pages]);
        let m = w
            .maps_in(space)
            .into_iter()
            .find(|m| m.address == code.address)
            .unwrap();
        assert_ne!(m.object, env.exe);
        assert_eq!(
            (m.offset, m.pages, m.rights, m.timeout),
            (0, code.pages, R | X, 77)
        );
        let (_, clone) = s.clones().next().unwrap();
        assert_eq!(w.at(clone.address()).unwrap().obj, m.object);
        // It reads the executable's octets.
        let Obj::Memory { data, .. } = &w.objects[m.object] else {
            unreachable!()
        };
        let Obj::Memory { data: exe, .. } = &w.objects[env.exe] else {
            unreachable!()
        };
        let at = (code.offset * 4096) as usize;
        assert_eq!(data[..], exe[at..at + data.len()]);
        m.object
    };
    assert!(s.writes());
    assert_eq!(s.memory(), Some(CLONE_PIECE));

    // The copies: the space with read and write, the clone with write
    // alone, the thread with read and write.
    env.w().calls.clear();
    debug::debug_copies(&mut s, &p, sp.slots(), true).expect("copied");
    {
        let w = env.w();
        let sc = w.at(s.address_space().unwrap().address()).unwrap();
        assert_eq!((sc.obj, sc.rights), (space, R | W));
        let (seg, cc) = s.clone_copies().next().unwrap();
        assert_eq!(seg, code);
        let cc = w.at(cc.address()).unwrap();
        assert_eq!((cc.obj, cc.rights), (clone, W));
        let threads: Vec<_> = s.threads().collect();
        assert_eq!(threads.len(), 1);
        let t = w.at(threads[0].1.address()).unwrap();
        assert_eq!((t.obj, t.rights), (main_thread(&w, &p), R | W));
        assert_eq!(s.thread(threads[0].0), Some(threads[0].1));
    }
    assert_eq!(
        debug::debug_copies(&mut s, &p, sp.slots(), false),
        Err(DebugError::CopiesMade)
    );

    // The debugger's work: a breakpoint, a watchpoint and steps.
    let main = main_thread(&env.w(), &p);
    if let Obj::Thread(t) = &mut env.w().objects[main] {
        t.breakpoints[5] = Some(0x1000);
        t.watchpoints[3] = Some(0x2000);
        t.stepping = 3;
    }
    // And the thread's timeout endpoint, set through its thread copy.
    let (_, tc) = s.threads().next().unwrap();
    thread::Calls::set_endpoint(&tc, thread::types::EndpointRole::TIMEOUT, Some(Slot(FAULT)))
        .expect("the debugger's timeout endpoint");
    assert!(matches!(&env.w().objects[main], Obj::Thread(t) if t.timeout.is_some()));

    env.w().calls.clear();
    debug::detach(
        &mut p,
        sp.slots(),
        s,
        Handlers {
            fault: Some(Endpoint::from(Slot(FAULT))),
            timeout: None,
        },
    )
    .expect("detached");
    // The eight steps, in order: 1. stop; 2. the copies revoked, the
    // space's, the clone's and the thread's, before anything is put back;
    // 3. the clone unmapped and the original mapped back; 4. the fault
    // and timeout endpoints; 5. the faults held; 6. the debug state, and
    // the suspends; 7. the clone destroyed; 8. resume.
    let mut want = vec![STOP, REVOKE, REVOKE, REVOKE, UNMAP, MAP];
    want.extend([LIST_THREADS, SET_ENDPOINT, SET_ENDPOINT]);
    want.extend([LIST_THREADS, READ_STATE, LIST_THREADS]);
    want.extend([UNSET; 10]);
    want.extend([STEPPING, READ_STATE]);
    want.extend([REVOKE, RESUME_JOB]);
    assert_eq!(calls(&env.w()), want);
    let w = env.w();
    let back = w
        .maps_in(space)
        .into_iter()
        .find(|m| m.address == code.address)
        .unwrap();
    assert_eq!(
        common::Mapping {
            cap: original.cap,
            ..back
        },
        original,
        "the executable's range, as spawn mapped it"
    );
    assert!(
        matches!(w.objects[clone], Obj::Destroyed),
        "the clone is gone"
    );
    let mem = w.at_id(CLONE_MEMORY).unwrap();
    assert!(!w.has_children(mem), "the clone's memory is free");
    assert_eq!(held(&w), before, "every copy is gone");
    let Obj::Thread(t) = &w.objects[main] else {
        unreachable!()
    };
    assert_eq!(
        (t.breakpoints, t.watchpoints, t.stepping),
        ([None; 6], [None; 4], 0)
    );
    let ep = w.cap(t.fault.unwrap()).unwrap();
    assert_eq!(ep.obj, w.at(FAULT).unwrap().obj);
    assert_eq!(t.timeout, None, "the debugger's timeout endpoint is unset");
    assert!(!w.jobs[&env.own].stopped);
    drop(w);
    sp.teardown(p).expect("torn down");
}

/// Detach cancels only the delivered faults it didn't record, and resumes
/// only the suspended threads it didn't record: the debugger's suspends,
/// and the withdrawals of faults queued on its endpoint (K50).
#[test]
fn detach_leaves_what_attach_recorded() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    let suspended = env.add_thread(ThreadState {
        suspended: true,
        ..Default::default()
    });
    let delivered = env.add_thread(ThreadState {
        fault_out: 2,
        ..Default::default()
    });
    let later_suspended = env.add_thread(ThreadState::default());
    let later_delivered = env.add_thread(ThreadState::default());
    let later_queued = env.add_thread(ThreadState::default());
    let s = debug::attach(&mut p, sp.slots(), None).expect("attached");
    // The debugger's session: a suspend, a fault it holds, and a fault
    // queued on its endpoint.
    {
        let mut w = env.w();
        let mut set = |o: ObjId, f: &dyn Fn(&mut ThreadState)| {
            if let Obj::Thread(t) = &mut w.objects[o] {
                f(t);
            }
        };
        set(later_suspended, &|t| t.suspended = true);
        set(later_delivered, &|t| t.fault_out = 2);
        set(later_queued, &|t| t.fault_out = 1);
    }
    env.w().calls.clear();
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    let count = |c: (u16, u16)| {
        env.w()
            .calls
            .iter()
            .filter(|s| (s.interface, s.method) == c)
            .count()
    };
    assert_eq!(count(CANCEL), 1, "the held fault alone");
    assert_eq!(
        count(RESUME),
        2,
        "the debugger's suspend and the withdrawal"
    );

    let a = env.thread(suspended);
    assert!(a.suspended && !a.canceled, "recorded: left suspended");
    let b = env.thread(delivered);
    assert!(b.fault_out == 2 && !b.canceled, "recorded: its fault left");
    let c = env.thread(later_suspended);
    assert!(!c.suspended, "the debugger's suspend undone");
    let d = env.thread(later_delivered);
    assert!(
        d.canceled && d.fault_out == 0 && !d.suspended,
        "the held fault canceled"
    );
    let e = env.thread(later_queued);
    assert!(e.withdrawn && !e.suspended, "withdrawn, then resumed");
    for o in [
        suspended,
        delivered,
        later_suspended,
        later_delivered,
        later_queued,
    ] {
        assert_eq!(env.thread(o).fault, None, "no fault endpoint");
    }
    sp.teardown(p).expect("torn down");
}

/// The two records are kept apart. A thread suspended at attach, which
/// the debugger resumed and then held a fault of, has that fault
/// canceled, and stays running. A thread with a fault delivered at attach,
/// answered during the session, whose next fault was queued on the
/// debugger's endpoint, is withdrawn and resumed.
#[test]
fn detach_undoes_what_changed_kind_during_the_session() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    let suspended = env.add_thread(ThreadState {
        suspended: true,
        ..Default::default()
    });
    let delivered = env.add_thread(ThreadState {
        fault_out: 2,
        ..Default::default()
    });
    let s = debug::attach(&mut p, sp.slots(), None).expect("attached");
    {
        let mut w = env.w();
        let mut set = |o: ObjId, f: &dyn Fn(&mut ThreadState)| {
            if let Obj::Thread(t) = &mut w.objects[o] {
                f(t);
            }
        };
        // Resumed by the debugger, then a fault it holds.
        set(suspended, &|t| {
            t.suspended = false;
            t.fault_out = 2;
        });
        // Its fault answered, then a new one queued on the debugger's
        // endpoint.
        set(delivered, &|t| t.fault_out = 1);
    }
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    let a = env.thread(suspended);
    assert!(
        a.canceled && a.fault_out == 0 && !a.suspended,
        "the debugger's held fault canceled: {a:?}"
    );
    let b = env.thread(delivered);
    assert!(
        b.withdrawn && !b.suspended,
        "withdrawn, then resumed: {b:?}"
    );
    sp.teardown(p).expect("torn down");
}

/// A detach whose restore fails gives the session back, with the clone
/// and the copies it couldn't remove; the process stays attached; and
/// detaching it again finishes, leaving the clone's memory free.
#[test]
fn a_failed_restore_gives_the_session_back() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    let before = held(&env.w());
    let mut s = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).expect("attached");
    debug::debug_copies(&mut s, &p, sp.slots(), true).expect("copied");
    // The original's map back fails once.
    env.w().fail_call = Some((memory_v1::INTERFACE, memory_v1::map::INDEX, common::BUSY));
    let r = debug::detach(&mut p, sp.slots(), s, Handlers::default()).unwrap_err();
    assert!(matches!(r.error, DebugError::Kernel(_)));
    let s = r.session.expect("the session, with its clone");
    assert_eq!(s.clones().count(), 1, "the clone kept");
    assert_eq!(s.address_space(), None, "the copies revoked");
    assert!(!env.stopped(), "resumed");
    // Still attached: another attach is refused.
    let again = debug::attach(&mut p, sp.slots(), None).map_err(no_session);
    assert_eq!(again.unwrap_err(), DebugError::Attached);
    let mem = env.w().at_id(CLONE_MEMORY).unwrap();
    assert!(env.w().has_children(mem), "the clone still holds memory");

    // Detaching again finishes.
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    let w = env.w();
    assert_eq!(held(&w), before, "the clone's slot is free");
    assert!(!w.has_children(mem), "the clone's memory is free");
    let space = space_of(&w, &p);
    let code = *p.code().next().unwrap();
    let m = w
        .maps_in(space)
        .into_iter()
        .find(|m| m.address == code.address)
        .unwrap();
    assert_eq!(m.object, env.exe, "the executable's range is back");
    drop(w);
    let s = debug::attach(&mut p, sp.slots(), None).expect("attached");
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    sp.teardown(p).expect("torn down");
}

/// An attach whose clone map fails, and whose undo then can't map the
/// original back either, gives the session back with its clone, and the
/// process stays attached; detaching it finishes the work, as after a
/// failed detach.
#[test]
fn a_failed_attach_undo_gives_the_session_back() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    let before = held(&env.w());
    let space = space_of(&env.w(), &p);
    let code = *p.code().next().unwrap();
    // A first run finds the undo's map: the map after the clone's.
    env.w().calls.clear();
    env.w().fail_call = Some((memory_v1::INTERFACE, memory_v1::map::INDEX, common::BUSY));
    let r = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).map_err(no_session);
    assert!(matches!(r.unwrap_err(), DebugError::Kernel(_)));
    let maps: Vec<usize> = env
        .w()
        .calls
        .iter()
        .enumerate()
        .filter(|(_, c)| (c.interface, c.method) == MAP)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(maps.len(), 2, "the clone's map, then the undo's");

    // The clone's map fails, and so does the undo's map of the original.
    env.w().calls.clear();
    env.w().fail_call = Some((memory_v1::INTERFACE, memory_v1::map::INDEX, common::BUSY));
    env.w().fail_at = Some((maps[1], common::BUSY));
    let e = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).unwrap_err();
    env.w().fail_at = None;
    assert!(matches!(e.error, DebugError::Kernel(_)));
    let s = e.session.expect("the session, with its clone");
    assert_eq!(s.clones().count(), 1, "the clone kept");
    assert!(!env.stopped(), "resumed");
    assert!(
        !env.w()
            .maps_in(space)
            .iter()
            .any(|m| m.address == code.address),
        "the code range is unmapped"
    );
    let mem = env.w().at_id(CLONE_MEMORY).unwrap();
    assert!(env.w().has_children(mem), "the clone still holds memory");
    // Attached: another attach is refused.
    let again = debug::attach(&mut p, sp.slots(), None).map_err(no_session);
    assert_eq!(again.unwrap_err(), DebugError::Attached);

    // Detaching finishes: the original back, the clone gone.
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    let w = env.w();
    assert_eq!(held(&w), before, "the clone's slot is free");
    assert!(!w.has_children(mem), "the clone's memory is free");
    let m = w
        .maps_in(space)
        .into_iter()
        .find(|m| m.address == code.address)
        .expect("the code mapped");
    assert_eq!(m.object, env.exe, "the executable's range is back");
    drop(w);
    let s = debug::attach(&mut p, sp.slots(), None).expect("attached");
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    sp.teardown(p).expect("torn down");
}

/// Attach's refusals with clone memory, each changing nothing: memory of
/// another job, a code mapping the process replaced, one of a mutable
/// object, and an executable anonymous clone.
#[test]
fn attach_refusals_change_nothing() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    let space = space_of(&env.w(), &p);
    let code = *p.code().next().unwrap();
    // The mappings without their copies' ids, which a mapping made again
    // changes.
    let state = |env: &Env| {
        let w = env.w();
        let maps: Vec<_> = w
            .maps_in(space)
            .into_iter()
            .map(|m| (m.address, m.object, m.offset, m.pages, m.rights, m.timeout))
            .collect();
        (held(&w), maps, w.made().len(), w.jobs[&env.own].stopped)
    };
    let before = state(&env);

    // Memory of another job: refused before the stop.
    env.w().calls.clear();
    let other = Piece {
        slot: OTHER_MEMORY,
        bits: 12,
    };
    let r = debug::attach(&mut p, sp.slots(), Some(other)).map_err(no_session);
    assert_eq!(r.unwrap_err(), DebugError::NotJobMemory);
    assert_eq!(calls(&env.w()), vec![OWNS]);
    assert_eq!(state(&env), before);

    // A code mapping the process replaced: another offset.
    let i = env
        .w()
        .mappings
        .iter()
        .position(|m| m.space == space && m.address == code.address)
        .unwrap();
    env.w().mappings[i].offset += 1;
    let r = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).map_err(no_session);
    assert_eq!(r.unwrap_err(), DebugError::CodeReplaced);
    let after = state(&env);
    assert_eq!((&after.0, after.2, after.3), (&before.0, before.2, false));
    assert!(
        !env.w()
            .calls
            .iter()
            .any(|c| (c.interface, c.method) == CLONE)
    );
    env.w().mappings[i].offset -= 1;

    // Writable code.
    env.w().mappings[i].rights |= W;
    let r = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).map_err(no_session);
    assert_eq!(r.unwrap_err(), DebugError::CodeReplaced);
    env.w().mappings[i].rights &= !W;

    // A mutable object.
    if let Obj::Memory { flags, .. } = &mut env.w().objects[env.exe] {
        *flags &= !IMMUTABLE;
    }
    let r = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).map_err(no_session);
    assert_eq!(r.unwrap_err(), DebugError::MutableCode);
    if let Obj::Memory { flags, .. } = &mut env.w().objects[env.exe] {
        *flags |= IMMUTABLE;
    }
    assert_eq!(state(&env), before);

    // A failure partway, at the clone's map: the original is put back,
    // and the clone destroyed.
    env.w().fail_call = Some((memory_v1::INTERFACE, memory_v1::map::INDEX, common::BUSY));
    let r = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).map_err(no_session);
    assert!(matches!(r.unwrap_err(), DebugError::Kernel(_)));
    assert_eq!(state(&env), before);
    let mem = env.w().at_id(CLONE_MEMORY).unwrap();
    assert!(!env.w().has_children(mem));

    // And it still attaches.
    let s = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).expect("attached");
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    assert_eq!(state(&env).0, before.0);
    sp.teardown(p).expect("torn down");
}

/// An executable segment with a zero-filled tail is an anonymous clone,
/// which a private clone can't replace: refused before the stop.
#[test]
fn attach_refuses_anonymous_code() {
    let mut w = Writer::program();
    w.load(1).memsz = 0x200;
    let file = w.build();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    assert!(!p.code().next().unwrap().in_place);
    env.w().calls.clear();
    let r = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).map_err(no_session);
    assert_eq!(r.unwrap_err(), DebugError::AnonymousCode);
    assert_eq!(calls(&env.w()), vec![]);
    // Without clone memory, it attaches.
    let s = debug::attach(&mut p, sp.slots(), None).expect("attached");
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    sp.teardown(p).expect("torn down");
}

/// Detach runs every step after one fails, and returns the first failure.
#[test]
fn detach_runs_every_step_after_a_failure() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    let before = held(&env.w());
    let mut s = debug::attach(&mut p, sp.slots(), Some(CLONE_PIECE)).expect("attached");
    debug::debug_copies(&mut s, &p, sp.slots(), false).expect("copied");
    env.w().fail_call = Some((
        thread_v1::INTERFACE,
        thread_v1::set_endpoint::INDEX,
        common::INVALID_ARGUMENT,
    ));
    let r = debug::detach(&mut p, sp.slots(), s, Handlers::default()).unwrap_err();
    assert!(matches!(r.error, DebugError::Kernel(_)));
    assert!(r.session.is_none(), "nothing left to give back");
    let w = env.w();
    assert_eq!(held(&w), before, "the copies and the clone are gone");
    assert!(!w.jobs[&env.own].stopped, "resumed");
    let mem = w.at_id(CLONE_MEMORY).unwrap();
    assert!(!w.has_children(mem));
    let space = space_of(&w, &p);
    let code = *p.code().next().unwrap();
    let m = w
        .maps_in(space)
        .into_iter()
        .find(|m| m.address == code.address)
        .unwrap();
    assert_eq!(m.object, env.exe);
    drop(w);
    // Attaching again works.
    let s = debug::attach(&mut p, sp.slots(), None).expect("attached");
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    sp.teardown(p).expect("torn down");
}

/// A copy refused partway removes what the call made.
#[test]
fn debug_copies_refused_partway_leave_nothing() {
    let file = program();
    let mut env = Env::new(&file);
    let mut sp = env.spawner();
    let mut p = spawn(&mut sp, begin(MEMORY, Some(OWN))).expect("spawned");
    for _ in 0..32 {
        env.add_thread(ThreadState::default());
    }
    let mut s = debug::attach(&mut p, sp.slots(), None).expect("attached");
    let before = held(&env.w());
    // 33 threads: one past the copies a session holds.
    let r = debug::debug_copies(&mut s, &p, sp.slots(), false);
    assert_eq!(r, Err(DebugError::SessionFull));
    assert_eq!(held(&env.w()), before);
    assert_eq!(s.address_space(), None);
    debug::detach(&mut p, sp.slots(), s, Handlers::default()).expect("detached");
    sp.teardown(p).expect("torn down");
}
