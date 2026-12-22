// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One program's world: the jobs, the two processes, the threads and the
//! pool (`aspis_kfuzz::pool`, `aspis_kfuzz::sandbox`). It is built from the
//! [`Bank`](crate::setup::Bank) and taken down again, so every program
//! starts from the same state.
//!
//! | Job | Its memory | Shares |
//! |---|---|---|
//! | The executors' | Their process, threads and contexts | 9 ms in 10 of each core from 1 |
//! | The victims' | The same, and the victims' data ([`Window::Data`]) | 0.6 ms |
//! | The arena's | The rest of the pool | 0.4 ms |
//! | The arena's child | Pages carved from the arena's: two levels below the root | None |
//! | The starved job, in one program in [`STARVE_EVERY`] | The victims' data instead, and no free page, with the supervisor as its memory server | None |
//!
//! The first two have [`MAIN_BUDGET_US`] of core 0 too, for their
//! processes' first threads.
//!
//! The threads' areas and the executors' CNodes are the root job's. No
//! capability in the pool names any of them, and a random call that ends
//! the victims' job can't take away memory that the supervisor reads.
//!
//! **What the supervisor serves,** besides the faults: the pool's pager
//! object, mapped at [`Window::Paged`]; memory requests, for the jobs whose
//! memory endpoint a call sets to the pool's, and the starved job's; the
//! victims' timeout faults, for a passive server and a computing victim;
//! and one SPI's and one MSI's handlers, bound to the pool's eventcount,
//! which its own records raise. A program of [`Flags::GLOBALS`] adds the
//! legal device calls ([`World::globals`]).

use aspis_kfuzz::area::{self, BUFFER, CONTROL, Main, PAGES, PARTS, PROGRAM, STACK, word};
use aspis_kfuzz::exec::{Count, ERROR_CODES};
use aspis_kfuzz::plan::Plan;
use aspis_kfuzz::pool::{self, HANDLE_POOL, ROOT_HANDLES, ROOT_POOL, Seed, WINDOW_PAGES, Window};
use aspis_kfuzz::program::{Flags, Mode, Program};
use aspis_kfuzz::reports::EXECUTOR;
use aspis_kfuzz::table::METHODS;
use aspis_kfuzz::{sandbox, victim};
use aspis_rt::interfaces::{
    address_space::v1 as space, cnode::v1 as cnode, device::v1 as device,
    device_memory::v1 as device_memory, endpoint::v1 as endpoint,
    interrupt_control::v1 as interrupt_control, interrupt_handler::v1 as interrupt_handler,
    job::v1 as job, memory::v1 as memory, pager_object::v1 as pager_object,
    sched_control::v1 as sched_control, thread::v1 as thread, untyped::v1 as untyped,
};
use aspis_rt::kernel::{
    AddressSpace, CNode, Device, DeviceMemory, InterruptControl, InterruptHandler, Job, Memory,
    PagerObject, SchedContext, Thread, Untyped,
};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::testing::{count, tell};
use aspis_rt::untyped::{Object, Piece};
use aspis_rt::window::{NO_PAGER_TIMEOUT, Rw};
use aspis_spawn::{Begin, Process, Sched, Start as Launch};
use aspis_startup_block::spawn_prefix;
use cnode::plain::SlotName;
use cnode::types::Rights;
use idl_rt::kernel::Slot;
use memory::types::MapRights;

use crate::setup::{DEVICE_VIEW, Lab, Msi, Times, note, slot};
use crate::{Totals, after_ms, badge};

/// The share of core 0 that each process's job has, for its first thread.
/// The supervisor has the rest (`kernel/src/testing/fuzz.rs`).
const MAIN_BUDGET_US: u64 = 2_000;
/// The pages carved into each job for its frames and tables.
const WORKER_PAGES: u64 = 128;
const VICTIMS_PAGES: u64 = 128;
const ARENA_PAGES: u64 = 256;
const CHILD_PAGES: u64 = 16;
/// The limits, in pages, pieces included.
const LIMIT: u64 = 1024;
/// One program in this many, by its victim seed, has the victims' data in
/// a starved job ([`World::starved`]), so memory requests, their answers
/// and memory faults happen.
const STARVE_EVERY: u64 = 4;
/// The starved job's free pages: none, so its first fault asks.
const STARVED_PAGES: u64 = 0;
const CHILD_LIMIT: u64 = 64;
/// The reply objects. Each stopped victim or pool thread keeps one.
const REPLIES: usize = 16;
/// How long a process may take to say where it is.
const HELLO_MS: u64 = 10_000;

const PAGE: u64 = 4096;
const RW: MapRights = MapRights(MapRights::READ.0 | MapRights::WRITE.0);
const DEEP: u8 = pool::RADIX as u8;

/// How long, in milliseconds, the executors wait at most for the victims
/// to get under way ([`World::start`]).
const VICTIM_START_MS: u64 = 100;

/// The shared interrupt the pool's handler is for: one of the SPIs the
/// in-QEMU tests use, which no device of QEMU `virt` drives
/// (`kernel/src/irq/handler_tests.rs`). Records raise it as its device
/// would (`aspis_kfuzz::program::Op::RaiseSpi`).
pub const POOL_SPI: u32 = 248;
/// The requester ID of the pool's device: segment 0, bus 0, device 31,
/// function 0, which QEMU's host bridge serves and no hardware is behind, so
/// nothing reads or writes what a program maps for it.
const DMA_REQUESTER: u32 = 31 << 3;
/// How long a fetch of the pager's pages may wait, in milliseconds, before
/// the toucher's page-deadline fault: the supervisor leaves some requests
/// unanswered.
const FETCH_MS: u64 = 5;

/// A thread the supervisor made.
pub struct Made {
    thread: CSlot,
    context: CSlot,
    /// The supervisor's endpoint, as the thread's faults reach it, when
    /// its timeout faults are to come there too: [`World::start`] sets
    /// that once the thread is under way.
    timeout: Option<u64>,
    /// The supervisor's view of its area's shared part, TCB and IPC buffer.
    pub view: Option<Rw>,
}

impl Made {
    pub fn thread(&self) -> Thread {
        Thread::from(Slot(self.thread.address))
    }

    /// Its own scheduling context's capability.
    pub fn context(&self) -> SchedContext {
        SchedContext::from(Slot(self.context.address))
    }

    /// Word `i` of its area.
    pub fn word(&self, i: usize) -> u64 {
        let view = self.view.as_ref();
        view.and_then(|v| v.read_word(8 * i as u64)).unwrap_or(0)
    }
}

/// What makes one thread different from another.
struct Role {
    /// Its area's number, and the kind of thread it is ([`word::ROLE`]).
    area: u64,
    role: u64,
    /// Where its thread and context come from, and its space.
    piece: Piece,
    space: AddressSpace,
    cnode: u64,
    core: usize,
    budget: u64,
    priority: u8,
    mcp: u8,
    badge: u64,
    /// Whether its timeout and context-withdrawn faults come to the
    /// supervisor too, a victim's.
    timeout: bool,
    /// Whether it serves as a passive server ([`word::PASSIVE`]).
    passive: bool,
}

/// A program's world (module docs).
pub struct World {
    /// The supervisor's slots and the engine's, as they were before.
    saved: (Slots, Slots),
    pub arena: Job,
    pub victims_job: Job,
    worker_job: Job,
    pub worker: Process,
    pub victims: Process,
    /// Where the victims' code is.
    code: u64,
    pub executors: [Option<Made>; sandbox::MAX_EXECUTORS as usize],
    pub victim_threads: [Option<Made>; sandbox::MAX_VICTIMS as usize],
    pub replies: [CSlot; REPLIES],
    /// The first reply object no stopped thread has.
    pub reply: usize,
    /// Which victims wait on an eventcount ([`Mode::Wait`]).
    waits: [bool; sandbox::MAX_VICTIMS as usize],
    /// The arena's child job, two levels below the root job.
    pub child_job: Option<Job>,
    /// The supervisor's capabilities to the pool's pager object, and to its
    /// MSI handler.
    pub pager: Option<u64>,
    pub msi: Option<u64>,
    /// The supervisor's copy of the arena's job-memory capability.
    pub job_memory: u64,
    /// The job whose memory the victims' data is, when it isn't the
    /// victims' own: a child of the root job with no free page and the
    /// supervisor as its memory server ([`STARVE_EVERY`]).
    pub starved: Option<Job>,
    /// The supervisor's job-memory capability to the starved job, which
    /// answers its requests one time in two.
    pub starved_memory: u64,
    /// Whether the global calls mapped a page of device memory at
    /// [`DEVICE_VIEW`].
    device_view: bool,
}

/// What building says when the kernel refuses a call.
fn must<T, E: core::fmt::Debug>(what: &str, r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("can't {what}: {e:?}"),
    }
}

/// Makes an `o` from the memory at `from` into slot `offset` of the CNode at
/// `node`, or into `node`'s own slot.
fn retype(from: u64, o: Object, node: u64, (index, depth): (u64, u8), offset: u64) {
    let u = Untyped::from(Slot(from));
    let r = untyped::Calls::retype(
        &u,
        o.kind(),
        o.size_arg(),
        Slot(node),
        index,
        depth,
        offset,
        1,
    );
    if let Err(e) = r {
        panic!("can't make {o:?}: {e:?}");
    }
}

impl Lab<'_> {
    /// Makes an `o` from `piece` into a new slot of the supervisor's.
    fn make(&mut self, piece: Piece, o: Object) -> CSlot {
        let s = slot(&mut self.slots);
        let at = (s.node_index, s.node_depth);
        retype(piece.slot, o, s.root, at, s.offset);
        s
    }

    /// Makes a memory object of `pages` pages from `piece`.
    fn make_memory(&mut self, piece: Piece, pages: u64) -> CSlot {
        let s = slot(&mut self.slots);
        let u = Untyped::from(Slot(piece.slot));
        must(
            "make a memory object",
            untyped::Calls::make_memory(&u, pages, s.address),
        );
        s
    }

    /// The slot at address `a`, to copy from.
    fn name(&self, a: u64) -> SlotName {
        SlotName {
            cnode: self.root.address(),
            index: a,
            depth: 64,
        }
    }

    /// A copy of the capability at `a`, with `data`: an endpoint's badge,
    /// or a CNode's guard.
    fn mint(&mut self, a: u64, rights: Rights, data: u64) -> CSlot {
        let s = slot(&mut self.slots);
        let from = self.name(a);
        must(
            "mint a capability",
            cnode::Calls::mint(&self.root, s.index, s.depth, from, rights, data),
        );
        s
    }

    /// A child of `of`, made from `record`, with `pages` of its own.
    fn child_job(&mut self, of: Job, record: CSlot, limit: u64, pages: u64) -> Job {
        let s = slot(&mut self.slots);
        must(
            "make a job",
            job::Calls::make_child(&of, Slot(record.address), s.address, limit),
        );
        let child = Slot(s.address);
        if pages != 0 {
            must(
                "carve pages",
                job::Calls::carve(&of, child, job::types::Unit::PAGES, pages, 0),
            );
        }
        Job::from(child)
    }

    /// Makes all of `giver` a piece of `to`'s.
    fn give(&mut self, to: Job, giver: Piece) -> Piece {
        let s = slot(&mut self.slots);
        let unit = job::types::Unit::PIECE;
        must(
            "carve a piece",
            job::Calls::carve(&self.job, to.slot(), unit, giver.slot, s.address),
        );
        Piece {
            slot: s.address,
            bits: giver.bits,
        }
    }

    /// Spawns `fuzz-worker` into `job_` from `memory`. Its first thread
    /// will say where it is through a copy of the endpoint with `badge`.
    fn spawn(&mut self, job_: Job, memory: Piece, priority: u8, mcp: u8, badge: u64) -> Process {
        let svc = self.mint(self.endpoint.address(), ALL, badge);
        let begin = Begin {
            executable: self.worker,
            job: job_,
            memory,
            caller_thread: self.me,
            memory_endpoint: None,
            manager_session: None,
            give_untyped: false,
            own_job: Some(job_),
        };
        let mut s = must("begin a spawn", self.spawner.begin(begin));
        must("name a capability", s.add(&[("svc", svc.address)]));
        self.spawned += 1;
        let launch = Launch {
            priority,
            mcp,
            sc: Sched {
                core: 0,
                budget: MAIN_BUDGET_US,
                period: sandbox::PERIOD_US,
            },
            id: None,
            request_prefix: spawn_prefix(self.spawned),
        };
        must("start a process", s.start(launch))
    }

    /// Makes a thread and its area (`aspis_kfuzz::area`), ready to resume.
    fn thread(&mut self, r: &Role, entry: u64, words: &[(usize, u64)], octets: &[u8]) -> Made {
        let object = self.make_memory(self.bank.own, PAGES);
        let memory_ = Memory::from(Slot(object.address));
        let base = area::area(r.area);
        for p in PARTS {
            must(
                "map an area",
                memory::Calls::map(
                    &memory_,
                    r.space.slot(),
                    base + p.at,
                    p.page,
                    p.pages,
                    RW,
                    NO_PAGER_TIMEOUT,
                ),
            );
        }
        let view = match Rw::map_in(self.area_view(r.area), memory_, 0) {
            Ok(v) => v,
            Err((_, e)) => panic!("can't see an area: {e:?}"),
        };
        let mut ok = view.write(PROGRAM, octets);
        let own = [(word::ROLE, r.role), (word::PASSIVE, u64::from(r.passive))];
        for &(i, v) in words.iter().chain(&own) {
            ok &= view.write_word(8 * i as u64, v);
        }
        // The thread control block: its second word is the IPC buffer's
        // address. The write to the buffer makes its page resident, which
        // `set_ipc_buffer` needs.
        ok &= view.write_word(CONTROL.page * PAGE + 8, base + BUFFER.at);
        ok &= view.write_word(BUFFER.page * PAGE, 0);
        assert!(ok, "the program doesn't fit its area");

        let thread = self.make(r.piece, Object::Thread);
        let context = self.make(r.piece, Object::SchedContext(8));
        let t = Thread::from(Slot(thread.address));
        let me = self.me.slot();
        must(
            "give a thread its spaces",
            thread::Calls::configure_space(&t, Slot(r.cnode), r.space.slot()),
        );
        must(
            "give a thread its IPC buffer",
            thread::Calls::set_ipc_buffer(&t, Some(Slot(object.address)), base + BUFFER.at),
        );
        let faults = self.mint(self.endpoint.address(), ALL, r.badge);
        must(
            "give a thread its fault endpoint",
            thread::Calls::set_endpoint(
                &t,
                thread::types::EndpointRole::FAULT,
                Some(Slot(faults.address)),
            ),
        );
        must("set a limit", thread::Calls::set_mcp(&t, me, r.mcp));
        must(
            "set a priority",
            thread::Calls::set_priority(&t, me, r.priority),
        );
        let mut x = [0; 31];
        x[0] = base;
        let registers = thread::plain::Registers {
            x,
            sp: base + STACK.end(),
            pc: entry,
            spsr: 0,
            tpidr: base + CONTROL.at,
        };
        must(
            "set a thread's registers",
            thread::Calls::write_registers(&t, &registers),
        );
        self.configure(r.core, &context, r.budget);
        must(
            "bind a context",
            thread::Calls::bind_context(&t, Slot(context.address)),
        );
        Made {
            thread,
            context,
            timeout: r.timeout.then_some(faults.address),
            view: Some(view),
        }
    }

    fn configure(&self, core: usize, context: &CSlot, budget: u64) {
        let Some(control) = self.control.get(core) else {
            panic!("no core {core}");
        };
        let context = Slot(context.address);
        must(
            "configure a context",
            sched_control::Calls::configure(control, context, budget, sandbox::PERIOD_US, 0, 0, 0),
        );
    }
}

/// Every right.
const ALL: Rights = Rights(15);

/// The pool as the supervisor fills it: its CNode's capability.
struct Pool<'a, 'b> {
    lab: &'a mut Lab<'b>,
    cnode: u64,
    /// The arena's memory.
    arena: Piece,
    /// What the victims' data is made from: a piece of the victims' job's,
    /// so a victim's thread can register an IPC buffer in it, or of the
    /// starved job's.
    data: Piece,
}

impl Pool<'_, '_> {
    /// Puts a copy of the capability at `a` in `seed`'s slot, with the
    /// seed's rights.
    fn copy(&mut self, seed: Seed, a: u64) {
        let from = self.lab.name(a);
        let rights = Rights(seed.rights());
        let to = CNode::from(Slot(self.cnode));
        if let Err(e) = cnode::Calls::copy(&to, seed.slot(), DEEP, from, rights) {
            panic!("can't give the pool its {}: {e:?}", seed.name());
        }
    }

    /// The same, badged.
    fn badge(&mut self, seed: Seed, a: u64, badge: u64) {
        let from = self.lab.name(a);
        let rights = Rights(seed.rights());
        let to = CNode::from(Slot(self.cnode));
        if let Err(e) = cnode::Calls::mint(&to, seed.slot(), DEEP, from, rights, badge) {
            panic!("can't give the pool its {}: {e:?}", seed.name());
        }
    }

    /// Makes an object of the arena's for `seed`. The supervisor keeps the
    /// first capability, so the pool's is a copy with the seed's rights.
    fn make(&mut self, seed: Seed, o: Object) -> CSlot {
        let s = self.lab.make(self.arena, o);
        self.copy(seed, s.address);
        s
    }
}

impl World {
    /// Builds the world for `p`, whose octets are `octets`. The executors
    /// do `check` first.
    pub fn build(
        lab: &mut Lab<'_>,
        plan: &Plan<'_>,
        p: &Program,
        octets: &[u8],
        check: u64,
    ) -> World {
        let at = count();
        let saved = (lab.slots.clone(), lab.spawner.slots().clone());
        let h = *p.header();
        let cores = lab.control.len();
        assert!(cores > 1, "the fuzzer needs two cores");
        let bank = lab.bank;

        // The jobs.
        let root = lab.job;
        let jobs = [
            (WORKER_PAGES, sandbox::EXECUTOR_BUDGET_US, MAIN_BUDGET_US),
            (VICTIMS_PAGES, sandbox::VICTIMS_BUDGET_US, MAIN_BUDGET_US),
            (ARENA_PAGES, sandbox::ARENA_BUDGET_US, 0),
        ];
        let [worker_job, victims_job, arena_job] = jobs.map(|(pages, share, main)| {
            let record = lab.make(bank.own, Object::Untyped(12));
            let j = lab.child_job(root, record, LIMIT, pages);
            for core in 0..cores {
                let budget = if core == 0 { main } else { share };
                if budget != 0 {
                    must(
                        "give a job its share",
                        job::Calls::set_share(
                            &root,
                            j.slot(),
                            core as u64,
                            budget,
                            sandbox::PERIOD_US,
                        ),
                    );
                }
            }
            j
        });
        let worker_piece = lab.give(worker_job, bank.worker);
        let executors_piece = lab.give(worker_job, bank.executors);
        let victims_piece = lab.give(victims_job, bank.victims);
        let threads_piece = lab.give(victims_job, bank.victim_threads);
        let arena_piece = lab.give(arena_job, bank.arena);
        // The victims' data, of the victims' job; or of a starved job, so
        // that the victims' touches ask the supervisor for memory.
        let starved = h.victim_seed.is_multiple_of(STARVE_EVERY).then(|| {
            let record = lab.make(bank.own, Object::Untyped(12));
            let j = lab.child_job(root, record, LIMIT, STARVED_PAGES);
            let ep = lab.mint(lab.endpoint.address(), ALL, badge::STARVED);
            let r = job::Calls::set_memory_endpoint(&j, Some(Slot(ep.address)));
            note(&mut lab.tally, ("job", "set_memory_endpoint"), &r);
            must("give the starved job a memory server", r);
            let m = slot(&mut lab.slots);
            let r = job::Calls::derive_memory(&j, m.address);
            note(&mut lab.tally, ("job", "derive_memory"), &r);
            must("derive the starved job's memory", r);
            (j, m.address)
        });
        let (starved, starved_memory) = (starved.map(|s| s.0), starved.map_or(0, |s| s.1));
        let data_piece = lab.give(starved.unwrap_or(victims_job), bank.data);
        let replies = [(); REPLIES].map(|()| lab.make(bank.own, Object::Reply));
        let at = Times::add(&mut lab.times.jobs, at);

        // The processes.
        let executors_at = sandbox::EXECUTOR_PRIORITY;
        let worker = lab.spawn(worker_job, worker_piece, executors_at, executors_at, HELLO);
        let victims = lab.spawn(
            victims_job,
            victims_piece,
            sandbox::VICTIM_PRIORITY,
            sandbox::POOL_MCP,
            HELLO + 1,
        );
        let mut reply = 0;
        let mut said = [None; 2];
        while said.contains(&None) {
            let r = Slot(replies.get(reply).map_or(0, |r| r.address));
            let deadline = Some(after_ms(HELLO_MS));
            let d = must(
                "hear from a process",
                endpoint::Calls::recv(&lab.endpoint, r, &[], deadline),
            );
            match said.get_mut(d.badge.wrapping_sub(HELLO) as usize) {
                Some(s) => *s = Main::decode(d.data.as_slice()),
                None => panic!(
                    "a process didn't start: {:?}",
                    kmsg::decode_fault(d.data.as_slice())
                ),
            }
            // The reply object stays with the caller, which is to wait for
            // good.
            reply += 1;
        }
        let [Some(worker_at), Some(victims_at)] = said else {
            panic!("a process said something else");
        };
        let at = Times::add(&mut lab.times.spawn, at);

        // The executors' capability space: a root CNode of two entries.
        let pool_ = lab.make(bank.own, Object::CNode(DEEP));
        let handles = lab.make(bank.own, Object::CNode(pool::HANDLES_RADIX as u8));
        let root_ = lab.make(bank.own, Object::CNode(pool::ROOT_RADIX as u8));
        let pool_name = lab.name(pool_.address);
        let handles_name = lab.name(handles.address);
        let into = |c: &CSlot| CNode::from(Slot(c.address));
        must(
            "make the handles",
            cnode::Calls::copy(
                &into(&handles),
                HANDLE_POOL,
                pool::HANDLES_RADIX as u8,
                pool_name,
                ALL,
            ),
        );
        must(
            "give the root its handles",
            cnode::Calls::mint(
                &into(&root_),
                ROOT_HANDLES,
                pool::ROOT_RADIX as u8,
                handles_name,
                ALL,
                u64::from(pool::HANDLES_GUARD_SIZE),
            ),
        );
        must(
            "give the root its pool",
            cnode::Calls::copy(
                &into(&root_),
                ROOT_POOL,
                pool::ROOT_RADIX as u8,
                pool_name,
                ALL,
            ),
        );
        let executors_root = lab.mint(root_.address, ALL, u64::from(pool::ROOT_GUARD_SIZE));

        // The threads.
        let code = victims_at.code;
        let words = [
            (word::LENGTH, octets.len() as u64),
            (word::SPACING, plan.spacing),
            (word::CODE, code),
            (word::CHECK, check),
            (word::STARVED, u64::from(starved.is_some())),
        ];
        let mut w = World {
            saved,
            arena: arena_job,
            victims_job,
            worker_job,
            worker,
            victims,
            code,
            executors: [None, None, None],
            victim_threads: [None, None, None],
            waits: h.modes.map(|m| m == Mode::Wait),
            replies,
            reply,
            child_job: None,
            pager: None,
            msi: None,
            job_memory: 0,
            starved,
            starved_memory,
            device_view: false,
        };
        for (n, to) in w.executors.iter_mut().take(h.executors.into()).enumerate() {
            let role = Role {
                area: n as u64,
                role: n as u64 + 1,
                piece: executors_piece,
                space: w.worker.address_space(),
                cnode: executors_root.address,
                core: n + 1,
                budget: sandbox::EXECUTOR_BUDGET_US,
                priority: sandbox::EXECUTOR_PRIORITY,
                mcp: sandbox::EXECUTOR_PRIORITY,
                badge: badge::EXECUTOR + n as u64,
                timeout: false,
                passive: false,
            };
            *to = Some(lab.thread(&role, worker_at.entry, &words, octets));
        }

        // The pool, and the victims' own CNodes, which have copies of
        // three of its objects.
        let mut pool_ = Pool {
            lab,
            cnode: pool_.address,
            arena: arena_piece,
            data: data_piece,
        };
        let served = pool_.make(Seed::EndpointServed, Object::Endpoint);
        // The victims' reply object, which the executors can reply through
        // too.
        let reply_other = pool_.make(Seed::ReplyOther, Object::Reply);
        let waited = pool_.make(Seed::EventcountWaited, Object::Eventcount);
        for n in 0..usize::from(h.victims) {
            let mode = h.modes.get(n).copied().unwrap_or(Mode::Compute);
            // Half the serving victims, by the victim seed: an active
            // server's caller donates nothing, so an executor can answer it
            // through the shared reply object.
            let passive = mode == Mode::Serve && (h.victim_seed >> n) & 1 == 0;
            let lab = &mut *pool_.lab;
            let cnode = if mode == Mode::Calls {
                executors_root
            } else {
                let c = lab.make(bank.own, Object::CNode(victim::RADIX as u8));
                for (slot, from) in [
                    (victim::EVENTCOUNT, waited),
                    (victim::ENDPOINT, served),
                    (victim::REPLY, reply_other),
                ] {
                    let from = lab.name(from.address);
                    let to = into(&c);
                    must(
                        "give a victim its capabilities",
                        cnode::Calls::copy(&to, slot, victim::RADIX as u8, from, Rights::READ),
                    );
                }
                lab.mint(c.address, ALL, u64::from(victim::GUARD_SIZE))
            };
            let role = Role {
                area: u64::from(sandbox::MAX_EXECUTORS) + n as u64,
                role: word::VICTIM + n as u64,
                piece: threads_piece,
                space: w.victims.address_space(),
                cnode: cnode.address,
                core: n + 1,
                budget: sandbox::VICTIMS_BUDGET_US,
                priority: sandbox::VICTIM_PRIORITY,
                mcp: sandbox::POOL_MCP,
                badge: badge::VICTIM + n as u64,
                // A passive server's, for its context-withdrawn faults,
                // and a computing victim's, for its timeout faults. Any
                // other victim would stop at each end of its budget until
                // the supervisor answered, and do little else.
                timeout: passive || mode == Mode::Compute,
                passive,
            };
            let made = lab.thread(&role, victims_at.entry, &words, octets);
            for (seeds, a) in [
                (
                    [Seed::Victim0, Seed::Victim1, Seed::Victim2],
                    made.thread.address,
                ),
                (
                    [Seed::Context0, Seed::Context1, Seed::Context2],
                    made.context.address,
                ),
            ] {
                if let Some(&s) = seeds.get(n) {
                    pool_.copy(s, a);
                }
            }
            if n == 0 {
                pool_.copy(Seed::VictimRead, made.thread.address);
            }
            if let Some(to) = w.victim_threads.get_mut(n) {
                *to = Some(made);
            }
        }
        pool_.copy(Seed::VictimSpace, w.victims.address_space().address());
        pool_.copy(Seed::JobVictims, victims_job.address());
        let filled = pool_.fill(arena_job, &w);
        (w.child_job, w.pager, w.msi) = (Some(filled.child), filled.pager, filled.msi);
        w.job_memory = filled.job_memory;
        if h.flags.has(Flags::GLOBALS) {
            w.globals(lab);
        }
        Times::add(&mut lab.times.pool, at);
        w
    }

    /// The legal global calls that a program of [`Flags::GLOBALS`] adds to
    /// those every program makes (the SPI's and MSI's handlers,
    /// [`Pool::fill`]): device memory given to the arena's job, whose end
    /// takes it back, and a page of it mapped in the supervisor's space,
    /// where nothing touches it. Each takes a fresh page of the device
    /// region, which no call resets.
    fn globals(&mut self, lab: &mut Lab<'_>) {
        let Some(region) = lab.device else {
            return;
        };
        let mut page = || {
            let s = slot(&mut lab.slots);
            let o = Object::Untyped(12);
            let u = Untyped::from(Slot(region.slot));
            let r = untyped::Calls::retype(
                &u,
                o.kind(),
                o.size_arg(),
                Slot(s.root),
                s.node_index,
                s.node_depth,
                s.offset,
                1,
            );
            r.ok().map(|()| s)
        };
        let (given, mapped) = (page(), page());
        if let Some(d) = given {
            let to = slot(&mut lab.slots);
            let r = job::Calls::give_device(&self.arena, Slot(d.address), to.address);
            note(&mut lab.tally, ("job", "give_device"), &r);
        }
        if let Some(d) = mapped {
            let m = slot(&mut lab.slots);
            let u = Untyped::from(Slot(d.address));
            let r = untyped::Calls::make_device_memory(&u, 12, m.address);
            note(&mut lab.tally, ("untyped", "make_device_memory"), &r);
            if r.is_ok() {
                let dm = DeviceMemory::from(Slot(m.address));
                let rights = device_memory::types::MapRights::READ;
                let r = device_memory::Calls::map(
                    &dm,
                    lab.space.slot(),
                    DEVICE_VIEW,
                    0,
                    1,
                    rights,
                    NO_PAGER_TIMEOUT,
                );
                note(&mut lab.tally, ("device_memory", "map"), &r);
                self.device_view = r.is_ok();
            }
        }
    }

    /// The address `offset` octets into window `w`, for the supervisor's
    /// own records, which name the victims' windows only to be refused.
    pub fn page(&self, w: Window, offset: u64) -> u64 {
        area::window(w, offset, area::area(0), self.code)
    }

    /// Starts the victims, then the executors.
    pub fn start(&mut self, lab: &mut Lab<'_>) {
        for v in self.victim_threads.iter().flatten() {
            must("start a victim", thread::Calls::resume(&v.thread()));
        }
        // The victims under way before the executors start: a touching one
        // has touched every page, a waiting one waits, and one that will be
        // a passive server waits in its receive. The kernel is asked about
        // those two, since a victim says that a round has begun before it
        // waits, and its small budget may end between the two. Bounded,
        // since a victim may be slow to be scheduled, and its program then
        // runs as it would have.
        let under_way = |(v, waits): (&Option<Made>, bool)| {
            v.as_ref().is_none_or(|v| {
                v.word(word::LOOPS) > 0
                    && (!(waits || v.word(word::PASSIVE) != 0)
                        || thread::Calls::read_state(&v.thread()).map_or(true, |s| s.wait != 0))
            })
        };
        for _ in 0..VICTIM_START_MS {
            if self.victim_threads.iter().zip(self.waits).all(under_way) {
                break;
            }
            crate::sleep_ms(1);
        }
        crate::sleep_ms(1);
        // Such a victim becomes a passive server now: it runs only on a
        // caller's context. It may have no receive to wait in: its job may
        // have gone, or another server may hold the reply object they
        // share, and its receive is refused as busy. Then it serves no one,
        // which is a state too.
        for v in self.victim_threads.iter().flatten() {
            if v.word(word::PASSIVE) != 0 {
                let _ = thread::Calls::unbind_context(&v.thread());
            }
        }
        // Then the timeout endpoints. Set earlier, a budget that ends before
        // the victim is under way would stop it until the supervisor, not
        // yet watching, answered: a passive server would never reach its
        // receive.
        for v in self.victim_threads.iter().flatten() {
            if let Some(faults) = v.timeout {
                must(
                    "give a victim its timeout endpoint",
                    thread::Calls::set_endpoint(
                        &v.thread(),
                        thread::types::EndpointRole::TIMEOUT,
                        Some(Slot(faults)),
                    ),
                );
            }
        }
        for e in self.executors.iter().flatten() {
            tell(EXECUTOR, e.thread.address);
        }
        lab.times.calls = lab.times.calls.wrapping_sub(count());
        for e in self.executors.iter().flatten() {
            must("start an executor", thread::Calls::resume(&e.thread()));
        }
    }

    /// Adds what the executors counted to `totals`.
    pub fn counts(&self, totals: &mut Totals) {
        for e in self.executors.iter().flatten() {
            for m in 0..METHODS.len() {
                totals.add(m, Count::from_word(e.word(word::COUNTS + m)));
            }
            for code in 0..ERROR_CODES {
                totals.add_error(code, e.word(word::ERRORS + code));
            }
        }
    }

    /// Takes the world down, and leaves the bank's memory whole.
    ///
    /// A random call may have ended the arena's or the victims' job, and so
    /// deleted what is taken down here. So an error from the victims'
    /// process is no finding: the accounts are checked afterwards. The
    /// executors' process is out of every random call's reach, and must go
    /// without one.
    pub fn tear_down(mut self, lab: &mut Lab<'_>) {
        lab.times.calls = lab.times.calls.wrapping_add(count());
        let at = count();
        for t in self.executors.iter_mut().chain(&mut self.victim_threads) {
            if let Some(v) = t.as_mut().and_then(|t| t.view.take()) {
                must("unmap an area's view", v.unmap());
            }
        }
        if self.device_view {
            must(
                "unmap the device page",
                space::Calls::unmap(&lab.space, DEVICE_VIEW, 1),
            );
        }
        let _ = lab.spawner.teardown(self.victims);
        must(
            "take the executors' process down",
            lab.spawner.teardown(self.worker),
        );
        for j in [self.arena, self.victims_job, self.worker_job]
            .into_iter()
            .chain(self.starved)
        {
            must("end a job", job::Calls::end(&j));
        }
        // The slots first, which hold copies of the supervisor's own
        // endpoint too; then whatever is left of each piece.
        let (slots, engine) = self.saved;
        wipe(&lab.root, &slots, &lab.slots);
        wipe(&lab.root, &engine, lab.spawner.slots());
        lab.slots = slots;
        *lab.spawner.slots() = engine;
        let b = lab.bank;
        for p in [
            b.msi,
            b.dma,
            b.data,
            b.arena,
            b.victim_threads,
            b.victims,
            b.executors,
            b.worker,
            b.own,
        ] {
            must(
                "revoke a piece",
                cnode::Calls::revoke(&lab.root, p.slot, 64),
            );
        }
        Times::add(&mut lab.times.teardown, at);
    }
}

/// Empties every slot that `now` gave out since `saved`.
fn wipe(root: &CNode, saved: &Slots, now: &Slots) {
    let end = 1 << 7;
    for i in end - saved.remaining()..end - now.remaining() {
        if let Some(s) = saved.slot(i) {
            must("empty a slot", cnode::Calls::delete(root, s.index, s.depth));
        }
    }
}

/// The badge of a process's first message; the second process's is one
/// more.
const HELLO: u64 = badge::HELLO;

/// What [`Pool::fill`] made that the world keeps.
struct Filled {
    child: Job,
    pager: Option<u64>,
    msi: Option<u64>,
    job_memory: u64,
}

impl Pool<'_, '_> {
    /// Puts every other seed in the pool.
    fn fill(&mut self, job_: Job, w: &World) -> Filled {
        let arena = self.arena;
        // Plain objects of the arena's.
        for (seed, o) in [
            (Seed::Reply, Object::Reply),
            // 2^9 octets: 7 entries, for the entries 0 to 7 that calls name
            // (kernel specification, K33).
            (Seed::WaitSet, Object::WaitSet(9)),
            (Seed::ThreadSpare, Object::Thread),
            (Seed::SpaceSpare, Object::AddressSpace),
            (Seed::ContextBlank, Object::SchedContext(8)),
            (Seed::CnodeEmpty, Object::CNode(pool::CNODE_RADIX as u8)),
            (Seed::Untyped, Object::Untyped(18)),
            (Seed::UntypedOther, Object::Untyped(16)),
            (Seed::UntypedPage, Object::Untyped(12)),
        ] {
            // Straight into the pool: these are the first capabilities to
            // their objects, as a program's own are.
            retype(arena.slot, o, self.cnode, (0, 0), seed.slot());
        }
        let endpoint = self.make(Seed::Endpoint, Object::Endpoint);
        self.copy(Seed::EndpointRead, endpoint.address);
        self.badge(Seed::EndpointBadged, endpoint.address, 0x11);
        let eventcount = self.make(Seed::Eventcount, Object::Eventcount);
        self.copy(Seed::EventcountRead, eventcount.address);
        let mine = self.lab.endpoint.address();
        self.badge(Seed::EndpointMemory, mine, badge::POOL);
        self.badge(Seed::EndpointFault, mine, badge::POOL + 1);

        // A context that is configured, and bound to nothing.
        let context = self.make(Seed::ContextSpare, Object::SchedContext(8));
        self.lab
            .configure(1, &context, sandbox::ARENA_BUDGET_US / 2);
        for (i, s) in [Seed::Control1, Seed::Control2, Seed::Control3]
            .into_iter()
            .enumerate()
        {
            if let Some(c) = self.lab.control.get(i + 1) {
                self.copy(s, c.address());
            }
        }

        // A CNode for `copy_table` to copy.
        let full = self.make(Seed::CnodeFull, Object::CNode(pool::CNODE_RADIX as u8));
        for (i, a) in [(1, endpoint), (5, eventcount)] {
            let from = self.lab.name(a.address);
            let to = CNode::from(Slot(full.address));
            must(
                "fill a CNode",
                cnode::Calls::copy(&to, i, pool::CNODE_RADIX as u8, from, Rights::READ),
            );
        }

        // Memory, and the victims' mapping of it.
        let memory_ = self.lab.make_memory(arena, WINDOW_PAGES);
        self.copy(Seed::Memory, memory_.address);
        self.copy(Seed::MemoryRead, memory_.address);
        let touched = self.lab.make_memory(self.data, WINDOW_PAGES);
        self.copy(Seed::MemoryTouched, touched.address);
        must(
            "map the victims' data",
            memory::Calls::map(
                &Memory::from(Slot(touched.address)),
                w.victims.address_space().slot(),
                w.page(Window::Data, 0),
                0,
                WINDOW_PAGES,
                RW,
                NO_PAGER_TIMEOUT,
            ),
        );

        // The jobs.
        let record = self.lab.make(arena, Object::Untyped(12));
        let child = self.lab.child_job(job_, record, CHILD_LIMIT, CHILD_PAGES);
        self.copy(Seed::Job, job_.address());
        self.copy(Seed::JobRead, job_.address());
        self.copy(Seed::JobChild, child.address());
        let s = slot(&mut self.lab.slots);
        must(
            "make a job-memory capability",
            job::Calls::derive_memory(&job_, s.address),
        );
        self.copy(Seed::JobMemory, s.address);
        self.badge(Seed::LogRing, self.lab.log_ring, badge::LOG);
        self.copy(Seed::LogRingRead, self.lab.log_ring);
        if let Some(a) = self.lab.boot_framebuffer {
            self.copy(Seed::BootFramebufferRead, a);
        }

        let pager = self.pager(w);
        let device_ = self.device();
        let (spi, msi) = (self.spi(), self.msi(device_));
        for (seed, h) in [(Seed::InterruptSpi, spi), (Seed::InterruptMsi, msi)] {
            if let Some(h) = h {
                let handler = InterruptHandler::from(Slot(h));
                let to = Slot(eventcount.address);
                must(
                    "bind an interrupt",
                    interrupt_handler::Calls::set_eventcount(&handler, to),
                );
                self.copy(seed, h);
            }
        }
        Filled {
            child,
            pager,
            msi,
            job_memory: s.address,
        }
    }

    /// The pool's pager object, served by the supervisor
    /// (`crate::watch`), and its memory, mapped in the victims' space at
    /// [`Window::Paged`]. Its fetches wait [`FETCH_MS`].
    fn pager(&mut self, w: &World) -> Option<u64> {
        let lab = &mut *self.lab;
        let ep = lab.mint(lab.endpoint.address(), ALL, badge::PAGER);
        let s = slot(&mut lab.slots);
        let fetch = FETCH_MS * aspis_rt::testing::frequency() / 1_000;
        let r = untyped::Calls::make_pager(
            &Untyped::from(Slot(self.arena.slot)),
            Slot(ep.address),
            WINDOW_PAGES,
            fetch,
            untyped::types::PagerFlags(0),
            s.address,
        );
        note(&mut lab.tally, ("untyped", "make_pager"), &r);
        must("make a pager object", r);
        let m = slot(&mut lab.slots);
        let rw = pager_object::types::Rights(
            pager_object::types::Rights::READ.0 | pager_object::types::Rights::WRITE.0,
        );
        let pager = PagerObject::from(Slot(s.address));
        must(
            "derive the pager's memory",
            pager_object::Calls::derive(&pager, m.address, rw),
        );
        self.copy(Seed::Pager, s.address);
        self.copy(Seed::MemoryPaged, m.address);
        must(
            "map the victims' paged window",
            memory::Calls::map(
                &Memory::from(Slot(m.address)),
                w.victims.address_space().slot(),
                w.page(Window::Paged, 0),
                0,
                WINDOW_PAGES,
                RW,
                u64::MAX,
            ),
        );
        Some(s.address)
    }

    /// A handler of [`POOL_SPI`], on core 1 if there is one: a global call
    /// every program makes, whose handler goes with the program's slots.
    fn spi(&mut self) -> Option<u64> {
        let lab = &mut *self.lab;
        let s = slot(&mut lab.slots);
        let core = u64::from(lab.control.len() > 1);
        let control = InterruptControl::from(Slot(lab.interrupt_control));
        // Edge-triggered, so a raise that finds it unacknowledged waits.
        let r = interrupt_control::Calls::get(&control, POOL_SPI, 1 | core << 8, s.address);
        note(&mut lab.tally, ("interrupt_control", "get"), &r);
        must("make the SPI's handler", r);
        Some(s.address)
    }

    /// The pool's device: two global calls every program makes, device
    /// control narrowed to [`DMA_REQUESTER`] and the device from it. Its
    /// object is from the bank, so it is gone before the next program's. One
    /// page of the arena's is mapped for it at [`pool::DEVICE_IO`]: a random
    /// program seldom maps memory and then names the same address again, so
    /// without it `resolve` and `unmap` would hardly ever return ok.
    fn device(&mut self) -> Device {
        let lab = &mut *self.lab;
        let (control, made) = (slot(&mut lab.slots), slot(&mut lab.slots));
        let all = Device::from(Slot(lab.device_control));
        let r = device::Calls::narrow(&all, DMA_REQUESTER, DMA_REQUESTER, control.address);
        note(&mut lab.tally, ("device", "narrow"), &r);
        must("narrow device control", r);
        let one = Device::from(Slot(control.address));
        let memory = Slot(lab.bank.dma.slot);
        let r = device::Calls::make_device(
            &one,
            DMA_REQUESTER,
            memory,
            lab.bank.dma.bits,
            made.address,
        );
        note(&mut lab.tally, ("device", "make_device"), &r);
        must("make the pool's device", r);
        self.copy(Seed::Device, made.address);
        let device_ = Device::from(Slot(made.address));
        let page = self.lab.make_memory(self.arena, 1);
        let read = device::types::Access::READ;
        let r = device::Calls::map(&device_, Slot(page.address), pool::DEVICE_IO, 0, 1, read);
        note(&mut self.lab.tally, ("device", "map"), &r);
        must("map a page for the pool's device", r);
        device_
    }

    /// One MSI vector's handler, on every core, which the pool's device
    /// asks for, as it must behind the SMMU: through the ITS, its table is
    /// from the bank, and the ITS's object goes in the slot before the
    /// handler. A machine with no MSI controller refuses, and the pool has
    /// no MSI handler.
    fn msi(&mut self, device_: Device) -> Option<u64> {
        let lab = &mut *self.lab;
        let its = lab.msi == Msi::Its;
        let Some(first) = lab.slots.alloc_run(1 + u64::from(its)) else {
            panic!("no free slots");
        };
        let cores = (1u64 << lab.control.len()) - 1;
        let table = its.then_some(Slot(lab.bank.msi.slot));
        let r = device::Calls::msi_alloc(&device_, 1 | cores << 32, table, first.address);
        note(&mut lab.tally, ("device", "msi_alloc"), &r);
        let made = r.ok()?;
        if made.handlers == 0 {
            return None;
        }
        let at = if its {
            lab.slots.slot(first.offset + 1)?
        } else {
            first
        };
        Some(at.address)
    }
}
