// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test root program (C17b; kernel specification K62 to K67, K79 to
//! K81).
//!
//! Test builds carry it as the initial image's `root-server` entry, in
//! place of the root server, so the in-QEMU tests run through
//! the boot stub's placement and the kernel's root build (ADR 0036, rule
//! 6). The kernel's `root_server` test resumes it, once, after every other
//! test (`kernel/src/root_tests.rs`). It runs the steps R0 to R50 in order,
//! reports `STEP | n` through the test trap as each passes, then [`DONE`],
//! and ends. A failed check panics: `aspis_rt::testing::fail` reports the
//! message, and the kernel's test fails with it.
//!
//! | Step | Checks |
//! |---|---|
//! | R0 | The root job's store takes one of its RAM untyped pieces |
//! | R1 | Its own start: `TPIDR_EL0`, the thread control block, the library, the bridge in root slot 34, the first free slot; the start's own slot and untyped allocators in its shape, through the bridge, and a bad destination that costs no piece; identify of a boot capability and a piece |
//! | R2 | Its own segments' rights and relocated pointers, and a child's write to its RELRO faults |
//! | R3 | A child's start: its `TPIDR_EL0`, CAPS (with the root server's log ring and initial image, and its CNode in the first free slot, each through the bridge, and an untyped piece), SELF, UNTYPED and first free slot |
//! | R4 | Two children share their text; one's data write isn't the other's |
//! | R5 | `test-child-dirty-tail`'s tails read zero (K66) |
//! | R6 | Exit: status 7 through `brk #0x0e00`, teardown, the job's account back (K81) |
//! | R7 | Panic: status 101, with a message's address and length |
//! | R8 | A child makes its own thread, whose `TPIDR_EL0` the builder gave |
//! | R9 | A child reads its main scheduling context's `consumed` |
//! | R10 | The engine's refusals, each leaving the account and slots as they were |
//! | R11 | The ID written after the start, and read by the child (K67) |
//! | R12 | Tearing a child down removes the thread it made |
//! | R13 | A panic on a child's second thread: the manager sees an exit whose status it can't read, since the main thread isn't at the `brk` (K81) |
//! | R14 | A child in a job of its own: stop it, read its registers, state and FP registers, write `x0` and the program counter, resume, and it reports the value; the rights of the copies `debug_copies` derives, of a read-only thread copy, and of spawn's own main-thread copy ([`debugging`]) |
//! | R15 | The child's memory: reads and writes of resident memory, which it sees; "not mapped", "not resident", and a write to its code without the clone refused |
//! | R16 | Hardware debugging end to end, as the child's fault handler: a breakpoint, stepped over (unset, step, set), a watchpoint and a 3-instruction step, each fault's event and address |
//! | R17 | The private clone: attach with clone memory, the clone reads the original code, a `brk #0` written into it faults, a second child of the program runs through the same address untouched and can't be debugged without a job of its own; detach while the child is stopped at the `brk`, with a breakpoint, a step and a suspend set: the child runs on to its exit, and the job's account is back |
//! | R18 | A crash dump: a two-thread child in a job of its own faults; the program writes its dump into an anonymous object and checks it with the reader ([`dump`]) |
//! | R19 | A child with a manager session, in root slot 6, calls `ready` on it, on the badge made for it; a child without one finds none ([`calls`]; `programs/test-call`) |
//! | R20 | The program, as its manager, configures the context of a thread that a child made, from a capability that came with no rights; then it ends the child's session, and the child's own capability is gone |
//! | R21 | A server announces its grant minter; a client binds with a grant minted there: refused outside the grant and for a major that isn't served, then two majors at once |
//! | R22 | A session's duplicate has a badge of its own, and closing it leaves the first |
//! | R23 | `end_sessions` while a client has a session: its capability is gone, another grant's session goes on, and the same grant binds again |
//! | R24 | A server calls another as part of a client's request: the other sees that request's deadline, or the nested call's own when it is detached |
//! | R25 | The program cancels a client in a call that has been delivered: the client sends the same request again and gets the kept answer, and the method ran once. A call that times out isn't sent again |
//! | R26 | A server forgets an answer that arrived, and keeps one, with its capability, whose caller was torn down |
//! | R27 | A stream on an eventcount, read on another core when there is one: an item between the empty pull and the wait isn't missed, nor, with two cores or more, is any of 25 that come from a pull's start to well after it |
//! | R28 | A process goes that holds a plain call: the call ends as delivered. A server goes during a call, and the next one on the endpoint gets the same request once, and nothing more but the close, on a session that it doesn't know |
//! | R29 | A one-way request; a one-way message that goes only while somebody receives; a receive that ends at its deadline; an answer to a message that nobody waits for; an answer's capability for a receive slot that is full; a delete from a slot that a revoke emptied |
//! | R30 | The test builds' UART read (K92): the octets the kernel's test put in the receive FIFO, once, then none |
//! | R31 | The startup block's 1.1 records (C19a): its own request-ID prefix, number 0; its feature word, and `RNDR` read when the word has FEAT_RNG; a physical address for each piece of UNTYPED; a child's prefix and features, no RANGES; and a prefix written with a child's ID |
//! | R32 to R39 | A device's DMA and MSIs, with QEMU's virtio-rng ([`dma`]): what it may reach and what it may not. With no IOMMU, R33 and R35 to R38 don't apply, and it reports `SKIPPED \| n` for each |
//! | R40 | Long messages, in memory objects both ways: bodies of every length; four sessions that share a server's three buffers; bodies and an answer that can't be read; bodies taken back before the first, the second, the middle and the last piece of their copy, after each of which a long message works, and one written over in the middle, of which the server runs its own copy; and 16 taken back at any time, each of which ran once or not at all. Reports `NOTE` with how many of those the server refused or cut short ([`calls`]; `programs/test-call`'s `bodies`) |
//! | R41 | A passive server with its guardian, and a client whose deadline ends while the method waits: the next call is served within a second ([`calls`]; `programs/test-call`'s `passive`) |
//! | R42 | A client with 1 ms in each second runs out in a method: it gets its context back, another client is served before it can run again, and its call, sent again, gets the answer of the one run. Reports `NOTE` with the rescues |
//! | R43 | A method that needs many of the spare's budgets, and more than its caller's, ends over several refills |
//! | R44 | Two clients call without a pause: after each rescue the server is back on its callers' time within two calls |
//! | R45 | A passive server refuses to start on an endpoint without the mark, with a one-way method, and with an answer that may be longer than a message |
//! | R46 | A worker that uses more than four of the spare's budgets before its first receive starts, and serves |
//! | R47 | 100 cached calls in a row, of which none is refused, and then one that its client's budget cuts, and that ran once. Reports `NOTE` with the rescues |
//! | R48 | How long the entropy service's requests take at EL0, 200 of each, with no session: `NOTE` with the longest and the median of each, in microseconds. Nothing is asserted about them |
//! | R49 | A client with 1 ms in each 100 calls as its budget ends, about 15 times, so that some calls lend the passive server a budget that is spent. Another client's calls don't wait for the first one's refill. Reports `NOTE` with the rescues |
//! | R50 | A window with a fetch timeout of 0 ([`paged`]): a pager reads a resident page of its own object and zeroes a part of it, which makes it dirty; a child reads that page, and takes a page-deadline fault at once at the next one, which isn't resident, and the pager is asked for nothing |
//!
//! **Its capability space.** The root server's root CNode has radix 7 and
//! a 50-bit guard: a root slot `r`'s own address, `r << 7`, resolves after
//! 57 bits, so a CNode operation can't name it at depth 64. Through the
//! bridge in root slot 34, `(34 << 7) | r` resolves all 64 bits at the
//! same slot: SELF names the root CNode that way, `(34 << 7) | 1`, CAPS
//! every boot capability, and the runtime's `start.slots` every slot it
//! gives. The program takes each boot capability it uses from CAPS, and
//! checks it is the slot the kernel's root build fills. It makes a CNode
//! of radix 7 and no guard in its first free slot, [`FIRST_FREE`]; the spawn
//! engine takes its slots from there, and every capability it copies,
//! such as the fault endpoint, lives there too; it records that CNode with
//! `aspis_rt::cspace::record`, so the runtime's identify names its slots.
//!
//! Earlier kernel tests used some of the untyped pieces the startup block
//! lists, so the program's own pool keeps only those `cnode/identify`
//! still finds. R1 also runs the runtime's pool, `start.untyped`, which
//! finds the used ones itself.

#![no_std]
#![no_main]

#[cfg(not(aspis_test_build))]
compile_error!("test-root is a test program: build it with `cargo xtask build --test-build`");

mod calls;
mod debugging;
mod dma;
mod dump;
mod paged;

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_rt::exit::Ending;
use aspis_rt::interfaces::{
    address_space::v1 as space, clock::v1 as clock, cnode::v1 as cnode, endpoint::v1 as endpoint,
    job::v1 as job, memory::v1 as memory, reply::v1 as reply, sched_control::v1 as sched_control,
    thread::v1 as thread, untyped::v1 as untyped,
};
use aspis_rt::kernel::{
    AddressSpace, CNode, Clock, Endpoint, Job, Memory, Reply, SchedControl, Thread, Untyped,
};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::start::Start;
use aspis_rt::testing;
use aspis_rt::untyped::{AllocError, Object as Obj, Piece, Pool};
use aspis_rt::window::{Area, Ro};
use aspis_spawn::{
    Begin, Config, Executable, Library, Process, Sched, SpawnError, Spawner, Start as Launch,
};
use aspis_startup_block::{Block, feature, layout, root_server, spawn_prefix};
use cnode::types::Kind;
use idl_rt::kernel::Slot;

/// What it reports (module docs; `kernel/src/root_tests.rs` holds the
/// same values).
const STEP: u64 = 0x5200;
const DONE: u64 = 0x52_444f_4e45;
/// A number for the test's log, which nothing checks: `NOTE << 32`, then the
/// step in 16 bits, then the number in 16.
const NOTE: u64 = 0x4e4f_5445;

/// The test child's modes, its environment's first octet
/// (`programs/test-child`, which documents each).
mod mode {
    pub const START: u8 = b'S';
    pub const DATA: u8 = b'D';
    pub const WRITE: u8 = b'W';
    pub const EXIT: u8 = b'X';
    pub const PANIC: u8 = b'P';
    pub const RELRO: u8 = b'R';
    pub const THREAD: u8 = b'T';
    pub const CONSUMED: u8 = b'C';
    pub const ID: u8 = b'I';
    pub const THREAD_PANIC: u8 = b'Q';
    pub const DEBUGGEE: u8 = b'G';
    pub const CRASH: u8 = b'K';
    pub const PREFIX: u8 = b'N';
    pub const PAGED: u8 = b'V';
}

/// Root slots the kernel's root build fills (kernel specification, "What
/// the root server receives").
const ROOT_CNODE: u64 = 1;
const FIRST_THREAD: u64 = 2;
const SCHED_CONTROL: u64 = 4;
const ROOT_JOB: u64 = 7;
const INITIAL_IMAGE: u64 = 8;
const LIBRARY: u64 = 13;
const BRIDGE: u64 = 34;
const FIRST_FREE: u64 = root_server::FIRST_FREE;

/// The radix of the CNode it makes in the first free slot, and of the
/// scheduling-control CNode.
const RADIX: u8 = 7;

/// The most cores the kernel brings up (its own `MAX_CORES`).
const MAX_CORES: usize = 8;

/// Where it maps the initial image to read it, and the spawn engine's
/// windows: ranges of its own space that nothing else uses.
const IMAGE_VIEW: u64 = 0x0000_5000_0000_0000;
const WINDOW: u64 = 0x0000_6000_0000_0000;
/// 8 MiB. The engine maps a whole executable at once, and `test-call`'s file
/// has more than 4 MiB with its debug information, which the image keeps.
const WINDOW_PAGES: u64 = 2048;
const BLOCKS: u64 = 0x0000_6100_0000_0000;
const BLOCK_PAGES: u64 = 16;

/// Each child's memory: 1 MiB, its skeleton and the rest as its untyped
/// pieces (K64).
const CHILD_BITS: u8 = 20;
/// The children's priority and scheduling: below the root server's 255,
/// 1 ms in 10 ms on the boot core.
const CHILD_PRIORITY: u8 = 100;
const CHILD_SCHED: Sched = Sched {
    core: 0,
    budget: 1_000,
    period: 10_000,
};
/// How long it waits for a child, in milliseconds.
const WAIT_MS: u64 = 5_000;

/// A page.
const PAGE: u64 = 4096;

/// A mapping's rights: read 1, write 2, execute 4.
const R: u64 = 1;
const RW: u64 = 3;
const RX: u64 = 5;

/// R2's objects: read-only data, a table of pointers the start relocates,
/// which the linker puts in RELRO, and writable data.
static WORDS: [u64; 2] = [0x1111, 0x2222];
static TABLE: [&u64; 2] = [&WORDS[0], &WORDS[1]];
static DATA_WORD: AtomicU64 = AtomicU64::new(0x3333);

/// `s` as a receive slot.
fn slot_name(s: &CSlot) -> endpoint::plain::SlotName {
    endpoint::plain::SlotName {
        cnode: s.root,
        index: s.index,
        depth: s.depth,
    }
}

/// Reports step `n` passed.
fn passed(n: u64) {
    testing::report(STEP | n);
}

/// Reports a number that step `n` leaves in the log.
fn note(n: u64, number: u64) {
    testing::report(NOTE << 32 | n << 16 | number.min(0xffff));
}

/// A deadline `ms` milliseconds from now.
fn after_ms(ms: u64) -> Option<u64> {
    match <Clock as clock::Calls>::deadline_after(ms * 1_000_000) {
        Ok(d) => Some(d),
        Err(e) => panic!("clock/deadline_after: {e:?}"),
    }
}

/// `TPIDR_EL0`.
fn tpidr() -> u64 {
    let tp: u64;
    // SAFETY: reads a system register EL0 may read; no memory.
    unsafe {
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack, preserves_flags));
    }
    tp
}

/// A job's account: its free, reserved and borrowed pages.
fn account(j: Job) -> (u64, u64, u64) {
    match job::Calls::info(&j) {
        Ok(r) => (r.free, r.reserved, r.borrowed),
        Err(e) => panic!("job/info: {e:?}"),
    }
}

/// The rights of the mapping at `address` in `space_`.
fn rights_at(space_: AddressSpace, address: u64) -> Option<u64> {
    let mut cursor = 0;
    loop {
        let r = match space::Calls::list(&space_, cursor, 0) {
            Ok(r) => r,
            Err(e) => panic!("address_space/list: {e:?}"),
        };
        for m in r.mappings.as_slice() {
            if (m.address..m.address + m.pages * PAGE).contains(&address) {
                return Some(m.flags & 7);
            }
        }
        if r.next == 0 {
            return None;
        }
        cursor = r.next;
    }
}

/// How a child ended: its fault, and its registers then.
struct Ended {
    site: kmsg::Site,
    fault: kmsg::Fault,
    regs: thread::plain::Registers,
    /// The fault message, as `aspis.kernel.fault/1` encodes it: R18's
    /// dump carries it.
    raw: [u8; kmsg::MAX_LEN],
    raw_len: usize,
}

impl Ended {
    /// How it ended (K81): the main thread's status only when the main
    /// thread is stopped at the exit `brk` the fault names.
    fn ending(&self) -> Ending {
        let x = &self.regs.x;
        aspis_rt::exit::ending(
            self.site.pc,
            self.site.esr,
            self.regs.pc,
            [x[0], x[1], x[2]],
        )
    }

    /// Its exit status (K81); a fault that isn't the main thread's exit
    /// fails the test.
    fn status(&self) -> u64 {
        match self.ending() {
            Ending::Exit { status, .. } => status,
            Ending::Elsewhere => panic!(
                "another thread of the child exited, at pc {:#x}; the main thread is at {:#x}",
                self.site.pc, self.regs.pc
            ),
            Ending::Fault => panic!(
                "the child faulted, not exited: {:?} at pc {:#x}, esr {:#x}",
                self.fault, self.site.pc, self.site.esr
            ),
        }
    }

    /// Checks it exited with status 0, the child's "passed".
    fn passed(&self, what: &str) {
        let s = self.status();
        assert!(s == 0, "{what}: the child failed its check {s}");
    }
}

/// The job's account and the spawner's slots that hold a capability:
/// what a refused spawn must leave as it was (R10).
type State = ((u64, u64, u64), u128);

/// The spawning half of the program: the engine, its memory, and what
/// waits for the children.
struct Lab<'a> {
    /// The root CNode, through the bridge.
    root: CNode,
    spawner: Spawner<'a>,
    pool: Pool<256>,
    job: Job,
    me: Thread,
    fault_ep: Endpoint,
    /// The endpoint children call the root on: R8's.
    svc: Endpoint,
    /// The log ring, by its CAPS address: a root slot, through the bridge.
    log: u64,
    /// The initial image's object, by its CAPS address.
    image: u64,
    /// The first free slot's CNode, through the bridge, as `start.slots` gave it.
    cnode: u64,
    /// Children's memory given back after a teardown, to use again.
    spare: [Option<Piece>; 8],
    /// The executables, in the initial image's object.
    child: Executable,
    /// The servers and the clients of R19 to R29's calls, and of R40 to R49's.
    call: Executable,
    dirty: Executable,
    manifest: Executable,
    /// The link address of test-child's RELRO's first page.
    child_relro: u64,
    /// test-child's ELF header, for its dump's auxiliary vector (R18).
    child_ehdr: [u8; 64],
    /// The processes spawned so far, refused ones included: the number in
    /// the last one's request-ID prefix (K91). Its own is 0.
    spawned: u32,
    /// Its own address space, where R18 maps its dump.
    own_space: AddressSpace,
    /// The cores it has a scheduling control of: R17 runs its child on
    /// another core than its own when there are two or more.
    cores: usize,
}

impl Lab<'_> {
    /// The kind of what the depth-64 address `a` names: a slot of a
    /// second-level CNode, such as an untyped CNode's or the first free slot's.
    /// An empty slot is `Kind::NONE`; an error is never expected at these
    /// addresses, so it fails the test.
    fn kind(&self, a: u64) -> Kind {
        match cnode::Calls::identify(&self.root, a, 64) {
            Ok(r) => r.kind,
            Err(e) => panic!("identify of {a:#x}: {e:?}"),
        }
    }

    /// A free slot of the first free slot's CNode.
    fn slot(&mut self) -> CSlot {
        match self.spawner.slots().alloc() {
            Some(s) => s,
            None => panic!("no free slot"),
        }
    }

    /// Makes an object into a new slot.
    fn make(&mut self, o: Obj) -> CSlot {
        let s = self.slot();
        if let Err(e) = self.pool.retype(o, 1, &s) {
            panic!("can't make {o:?}: {e:?}");
        }
        s
    }

    /// Deletes what `s` holds, and frees the slot.
    fn remove(&mut self, s: CSlot) {
        if let Err(e) = cnode::Calls::delete(&self.root, s.index, s.depth) {
            panic!("can't delete slot {:#x}: {e:?}", s.address);
        }
        self.spawner.slots().free(&s);
    }

    /// Fresh untyped memory of `2^bits` octets, a whole piece: a spare
    /// one, or a new one.
    fn memory(&mut self, bits: u8) -> Piece {
        if let Some(p) = self
            .spare
            .iter_mut()
            .find(|p| p.is_some_and(|p| p.bits == bits))
            .and_then(Option::take)
        {
            return p;
        }
        let s = self.slot();
        match self.pool.carve(bits, &s) {
            Ok(p) => p,
            Err(e) => panic!("can't carve 2^{bits} octets: {e:?}"),
        }
    }

    /// Keeps `p`, from which nothing is derived, for another child.
    fn spare(&mut self, p: Piece) {
        if let Some(s) = self.spare.iter_mut().find(|s| s.is_none()) {
            *s = Some(p);
        }
    }

    /// One spawn, as the engine takes it (aspis-spawn's crate docs), for
    /// `job_`, from `memory`, against `caller`'s priorities. The engine's
    /// error carries the kernel's, as aspis-spawn's own functions do.
    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    fn try_spawn(
        &mut self,
        exe: Executable,
        job_: Job,
        memory: Piece,
        caller: Thread,
        env: &[u8],
        caps: &[(&str, u64)],
        id: Option<[u8; 32]>,
    ) -> Result<Process, SpawnError> {
        let request_prefix = self.next_prefix();
        let mut s = self.spawner.begin(Begin {
            executable: exe,
            job: job_,
            memory,
            caller_thread: caller,
            memory_endpoint: None,
            manager_session: None,
            give_untyped: true,
            own_job: None,
        })?;
        s.add(caps)?;
        s.environment(env)?;
        s.start(Launch {
            priority: CHILD_PRIORITY,
            mcp: CHILD_PRIORITY,
            sc: CHILD_SCHED,
            id,
            request_prefix,
        })
    }

    /// The next process's request-ID prefix: no two processes get the same
    /// (K91).
    fn next_prefix(&mut self) -> [u8; 8] {
        self.spawned += 1;
        spawn_prefix(self.spawned)
    }

    /// Spawns `exe` from fresh memory with the environment `env`, the
    /// named capabilities `caps`, and no ID.
    fn spawn(&mut self, exe: Executable, env: &[u8], caps: &[(&str, u64)]) -> (Process, Piece) {
        let memory = self.memory(CHILD_BITS);
        let (job_, me) = (self.job, self.me);
        match self.try_spawn(exe, job_, memory, me, env, caps, None) {
            Ok(p) => (p, memory),
            Err(e) => panic!("spawn refused: {e:?}"),
        }
    }

    /// Waits for `p`'s next fault on the fault endpoint, with a fresh reply
    /// object, which the caller removes after the teardown: a delivered
    /// fault holds its reply object while the thread lives.
    fn wait(&mut self, p: &Process) -> (Ended, CSlot) {
        let (_, ended, reply_) = self.wait_any(core::iter::once(p), after_ms(WAIT_MS));
        (ended, reply_)
    }

    /// The same, of whichever of these children faults first, by the count
    /// `by`, and which that is.
    fn wait_any<'p>(
        &mut self,
        mut of: impl Iterator<Item = &'p Process> + Clone,
        by: Option<u64>,
    ) -> (usize, Ended, CSlot) {
        let reply_ = self.make(Obj::Reply);
        let d = endpoint::Calls::recv(&self.fault_ep, Slot(reply_.address), &[], by);
        let d = match d {
            Ok(d) => d,
            Err(e) => panic!(
                "no fault from the child (badge {:?}): {e:?}",
                of.next().map(Process::badge)
            ),
        };
        let Some((i, p)) = of.enumerate().find(|(_, p)| p.badge() == d.badge) else {
            panic!("a fault from another child (badge {})", d.badge);
        };
        let Some((site, fault)) = kmsg::decode_fault(d.data.as_slice()) else {
            panic!("a fault message that doesn't decode");
        };
        let regs = match thread::Calls::read_registers(&p.thread()) {
            Ok(r) => r,
            Err(e) => panic!("can't read the child's registers: {e:?}"),
        };
        let data = d.data.as_slice();
        let mut raw = [0u8; kmsg::MAX_LEN];
        match raw.get_mut(..data.len()) {
            Some(r) => r.copy_from_slice(data),
            None => panic!("a fault message of {} octets", data.len()),
        }
        let ended = Ended {
            site,
            fault,
            regs,
            raw,
            raw_len: data.len(),
        };
        (i, ended, reply_)
    }

    /// Tears `p` down, removes the reply object its fault held, and keeps
    /// its memory for the next child.
    fn end(&mut self, p: Process, memory: Piece, reply_: CSlot) {
        if let Err(e) = self.spawner.teardown(p) {
            panic!("teardown: {e:?}");
        }
        self.remove(reply_);
        self.spare(memory);
    }

    /// Spawns `exe`, waits for it to end, and tears it down.
    fn run(&mut self, exe: Executable, env: &[u8], caps: &[(&str, u64)]) -> Ended {
        let (p, memory) = self.spawn(exe, env, caps);
        let (ended, reply_) = self.wait(&p);
        self.end(p, memory, reply_);
        ended
    }

    /// What a refused spawn must leave as it was: the job's account, and
    /// which slots of the first free slot's CNode hold a capability.
    fn state(&mut self) -> State {
        let mut held = 0u128;
        for i in 0..1u64 << RADIX {
            if self.kind((FIRST_FREE << RADIX) | i) != Kind::NONE {
                held |= 1 << i;
            }
        }
        (account(self.job), held)
    }

    /// Checks that the engine refused a spawn with `want`, and changed
    /// nothing.
    fn refused(
        &mut self,
        what: &str,
        r: Result<Process, SpawnError>,
        want: SpawnError,
        before: State,
    ) {
        match r {
            Err(e) if e == want => {}
            Err(e) => panic!("{what}: refused with {e:?}, not {want:?}"),
            Ok(_) => panic!("{what}: the engine took it"),
        }
        let now = self.state();
        assert!(now == before, "{what}: {before:x?} became {now:x?}");
    }
}

/// The environment for a child that checks its text: the mode, then the
/// executable's first page in its object (`programs/test-child`).
fn text_env(mode: u8, exe: &Executable) -> [u8; 9] {
    let mut e = [0u8; 9];
    e[0] = mode;
    if let Some(page) = e.get_mut(1..) {
        page.copy_from_slice(&(exe.offset / PAGE).to_le_bytes());
    }
    e
}

/// Builds the lab (module docs): the CNode in the first free slot, the fault and
/// service endpoints, the windows and the executables, over the pool.
fn lab<'a>(start: &mut Start<'_>, mut pool: Pool<256>, control: &'a [SchedControl]) -> Lab<'a> {
    let self_ = start.block.self_;
    let space_ = AddressSpace::from(Slot(self_.address_space));
    // The first free slot: a CNode of radix 7, whose slots resolve at 64 bits.
    // The runtime gives it through the bridge, and names it at 57 bits.
    let Some(first) = start.slots.alloc() else {
        panic!("no first free slot");
    };
    assert_eq!(
        (first.address, first.index, first.depth),
        (root_server::bridged(FIRST_FREE), FIRST_FREE, 57),
        "the first free slot isn't FIRST_FREE through the bridge"
    );
    if let Err(e) = pool.retype(Obj::CNode(RADIX), 1, &first) {
        panic!("can't make the CNode in the first free slot: {e:?}");
    }
    // Recorded, so the runtime's identify names its slots, not the CNode.
    let layout = aspis_rt::cspace::Layout {
        address: first.index,
        depth: first.depth,
        radix: RADIX,
        guard_size: 0,
        guard: 0,
    };
    if let Err(e) = aspis_rt::cspace::record(&layout) {
        panic!("can't record the CNode in the first free slot: {e:?}");
    }
    let Some(log) = start.block.cap("log_ring") else {
        panic!("CAPS names no log_ring");
    };
    let Ok(mut slots) = Slots::over(&self_, first.address, RADIX) else {
        panic!("the first free slot's CNode doesn't fit");
    };
    let mut endpoint_ = || {
        let Some(s) = slots.alloc() else {
            panic!("no slot for an endpoint");
        };
        if let Err(e) = pool.retype(Obj::Endpoint, 1, &s) {
            panic!("can't make an endpoint: {e:?}");
        }
        Endpoint::from(Slot(s.address))
    };
    let (fault_ep, svc) = (endpoint_(), endpoint_());
    // The runtime's identify, through the record, names the endpoint in
    // its slot, not the first free slot's CNode.
    match aspis_rt::identify::identify(fault_ep.address()) {
        Ok(Some(id)) if id.kind == idl_rt::meta::Kind::Endpoint => {}
        other => panic!("identify of the fault endpoint: {other:?}"),
    }

    // The initial image, read through a read-only view, for the children's
    // entries.
    let image_cap = boot_cap(start, "initial_image", INITIAL_IMAGE);
    let image = Memory::from(Slot(image_cap));
    let pages = match memory::Calls::info(&image) {
        Ok(i) => i.pages,
        Err(e) => panic!("memory/info on the initial image: {e:?}"),
    };
    // SAFETY: the range is the root server's own, and nothing else maps
    // there.
    let Some(view) = (unsafe { Area::new(space_, IMAGE_VIEW, pages) }) else {
        panic!("the image view's range is bad");
    };
    let view = match Ro::map_in(view, image, 0) {
        Ok(v) => v,
        Err((_, e)) => panic!("can't map the initial image: {e:?}"),
    };
    // The object is whole pages; the image, the length its header
    // declares.
    let bytes = view.bytes();
    let initfs = match initfs::Image::parse(bytes) {
        Err(initfs::Error::LengthMismatch { declared, .. }) => {
            initfs::Image::parse(bytes.get(..declared as usize).unwrap_or(bytes))
        }
        r => r,
    };
    let initfs = match initfs {
        Ok(i) => i,
        Err(e) => panic!("the initial image doesn't parse: {e:?}"),
    };
    let exe = |name: &str| {
        let Some(e) = initfs.entry(name) else {
            panic!("the initial image has no {name}");
        };
        let ex = Executable {
            object: image,
            offset: e.offset,
            len: e.data.len() as u64,
        };
        (ex, e.data)
    };
    let (child, file) = exe("test-child");
    let child_relro = match aspis_elf::plan(file).map(|p| p.relro()) {
        Ok(Some(r)) => r.start,
        Ok(None) => panic!("test-child has no RELRO"),
        Err(e) => panic!("test-child doesn't plan: {e:?}"),
    };
    let mut child_ehdr = [0u8; 64];
    match file.get(..64) {
        Some(h) => child_ehdr.copy_from_slice(h),
        None => panic!("test-child is shorter than its ELF header"),
    }
    let (dirty, manifest) = (exe("test-child-dirty-tail").0, exe("manifest").0);
    let call = exe("test-call").0;

    // The library, from its header where the root server's LIBRARY record
    // says it is mapped.
    let lib = start.block.library;
    // SAFETY: the kernel's root build mapped the library there, read-only,
    // for the process's life.
    let bytes = unsafe {
        core::slice::from_raw_parts(
            core::ptr::with_exposed_provenance::<u8>(lib.base as usize),
            lib.size as usize,
        )
    };
    let h = match aspis_kil_format::header(bytes) {
        Ok(h) => h,
        Err(e) => panic!("the library's header: {e:?}"),
    };
    let library = Library {
        object: Memory::from(Slot(boot_cap(start, "library", LIBRARY))),
        data_pages: u64::from(h.code_start) / PAGE,
        code_pages: u64::from(h.code_end - h.code_start).div_ceil(PAGE),
    };
    // SAFETY: both ranges are the root server's own, nothing else maps
    // there, and the engine holds them for good.
    let (window, blocks) = unsafe {
        (
            Area::new(space_, WINDOW, WINDOW_PAGES),
            Area::new(space_, BLOCKS, BLOCK_PAGES),
        )
    };
    let (Some(window), Some(blocks)) = (window, blocks) else {
        panic!("the engine's ranges are bad");
    };
    Lab {
        root: CNode::from(Slot(self_.root_cnode)),
        spawner: Spawner::new(Config {
            slots,
            window,
            blocks,
            sched_control: control,
            fault_endpoint: fault_ep,
            library,
            cpu_features: start.cpu_features(),
        }),
        pool,
        job: Job::from(Slot(boot_cap(start, "root_job", ROOT_JOB))),
        me: Thread::from(Slot(self_.main_thread)),
        fault_ep,
        svc,
        log,
        image: image_cap,
        cnode: first.address,
        spare: [None; 8],
        child,
        call,
        dirty,
        manifest,
        child_relro,
        child_ehdr,
        spawned: 0,
        own_space: space_,
        cores: control.len(),
    }
}

/// R0: the root job's store takes a RAM piece: the smallest the store
/// accepts, trying the next when it refuses one. Returns the piece's
/// address, whose capability the store took.
fn give_piece(start: &Start<'_>, root: CNode, job_: Job) -> u64 {
    let ident = |a: u64| cnode::Calls::identify(&root, a, 64).map_or(Kind::NONE, |r| r.kind);
    let Some(u) = start.block.untyped else {
        panic!("the root server has no UNTYPED record");
    };
    let mut ram: [(u8, u64); 256] = [(0, 0); 256];
    let mut n = 0;
    for (address, piece) in u.iter() {
        if !piece.device
            && ident(address) == Kind::UNTYPED
            && let Some(r) = ram.get_mut(n)
        {
            *r = (piece.bits, address);
            n += 1;
        }
    }
    let ram = ram.get_mut(..n).unwrap_or(&mut []);
    ram.sort_unstable();
    let before = account(job_);
    let Some((bits, given)) = ram
        .iter()
        .copied()
        .find(|&(_, a)| job::Calls::give_root(&job_, Slot(a)).is_ok())
    else {
        panic!("the store took none of {n} RAM pieces");
    };
    let after = account(job_);
    assert_eq!(
        after.0,
        before.0 + (1 << (bits - 12)),
        "the store's free pages didn't grow by the piece's: {before:?} then {after:?}"
    );
    // Its slot is empty now; an error would be a broken untyped CNode.
    match cnode::Calls::identify(&root, given, 64) {
        Ok(r) => assert_eq!(r.kind, Kind::NONE, "the piece's capability stayed"),
        Err(e) => panic!("identify of the given piece {given:#x}: {e:?}"),
    }
    given
}

/// The boot capability CAPS names `name`, checked to be root slot `r`
/// through the bridge, as the kernel's root build fills it (kernel
/// specification, "What the root server receives").
fn boot_cap(start: &Start<'_>, name: &str, r: u64) -> u64 {
    let Some(a) = start.cap(name) else {
        panic!("CAPS names no {name}");
    };
    assert_eq!(
        a,
        root_server::bridged(r),
        "CAPS' {name} isn't root slot {r}"
    );
    a
}

/// R1, the runtime in the root server's shape (module docs): the start's
/// slot allocator gives a root slot through the bridge, where the start's
/// untyped pool makes a memory object, spending the pieces earlier tests
/// and the program's own pool used; a bad destination, a root slot's own
/// address, which a destination's lookup at 64 bits refuses, costs no
/// piece; and identify names a boot capability through the bridge and a
/// piece through its untyped CNode, which the CNode record doesn't hold.
fn runtime(start: &mut Start<'_>, root: CNode) {
    let (Some(s), Some(t)) = (start.slots.alloc(), start.slots.alloc()) else {
        panic!("no free root slots");
    };
    assert_eq!(s.address, root_server::bridged(FIRST_FREE + 1));
    let used = match start.untyped.make_memory(1, &s) {
        Ok(i) => i,
        Err(e) => panic!("make_memory into a slot of start.slots: {e:?}"),
    };
    let usable = |p: &Pool<{ aspis_startup_block::MAX_PIECES }>| p.pieces().filter(|e| e.3).count();
    let before = usable(start.untyped);
    let bad = CSlot {
        address: t.index << 7,
        ..t
    };
    match start.untyped.make_memory(1, &bad) {
        Err(AllocError::Retype(_)) => {}
        r => panic!("make_memory into a root slot's own address: {r:?}"),
    }
    assert_eq!(
        usable(start.untyped),
        before,
        "a bad destination spent a piece"
    );

    let object = idl_rt::meta::Kind::Object;
    let kind = |a: u64| match aspis_rt::identify::identify(a) {
        Ok(Some(id)) => id.kind,
        other => panic!("identify of {a:#x}: {other:?}"),
    };
    assert_eq!(kind(s.address), object("aspis.kernel.memory"));
    let job_ = boot_cap(start, "root_job", ROOT_JOB);
    assert_eq!(kind(job_), object("aspis.kernel.job"));
    // The piece the make used, which is still untyped memory.
    let Some((piece, ..)) = start.untyped.pieces().nth(used) else {
        panic!("the start's pool lost piece {used}");
    };
    assert_eq!(kind(piece), object("aspis.kernel.untyped"));

    if let Err(e) = cnode::Calls::delete(&root, s.index, s.depth) {
        panic!("can't delete the memory object: {e:?}");
    }
    start.slots.free(&t);
    start.slots.free(&s);
}

/// R1: its own start.
fn own_start(start: &Start<'_>, root: CNode) {
    let self_ = start.block.self_;
    let m = start.block.main_thread;
    assert_eq!(
        tpidr(),
        m.thread_pointer,
        "TPIDR_EL0 isn't MAIN_THREAD's thread pointer"
    );
    // SAFETY: the start area's thread-pointer page is mapped read-write.
    let word = unsafe {
        core::ptr::with_exposed_provenance::<u64>(
            (m.thread_pointer + layout::TCB_IPC_BUFFER) as usize,
        )
        .read_volatile()
    };
    assert_eq!(
        word, m.ipc_buffer,
        "the thread control block's word 8 isn't the IPC buffer"
    );
    assert!(
        aspis_rt::library::installed(),
        "the library isn't installed"
    );
    assert_eq!(
        self_.root_cnode,
        (BRIDGE << 7) | 1,
        "SELF's root CNode isn't the bridge"
    );
    // A root slot by its index, at the root's guard and radix.
    let depth = self_.guard_size + self_.radix;
    assert_eq!(depth, 57, "the root CNode's guard and radix");
    let slot_kind = |r: u64| cnode::Calls::identify(&root, r, depth).map(|x| x.kind).ok();
    assert_eq!(
        slot_kind(ROOT_CNODE),
        Some(Kind::CNODE),
        "root slot 1 through the bridge"
    );
    assert_eq!(
        slot_kind(FIRST_THREAD),
        Some(Kind::THREAD),
        "root slot 2 through the bridge"
    );
}

/// R2: its own segments' rights and relocated table, and a child's write
/// to its RELRO.
fn segments(start: &Start<'_>, l: &mut Lab<'_>) {
    let own = AddressSpace::from(Slot(start.block.self_.address_space));
    let rights = |a: u64| rights_at(own, a);
    assert_eq!(
        rights((main as fn(&mut Start<'_>) -> u64) as usize as u64),
        Some(RX),
        "the text isn't read and execute"
    );
    assert_eq!(
        rights(WORDS.as_ptr() as u64),
        Some(R),
        "the read-only data isn't read-only"
    );
    assert_eq!(
        rights(TABLE.as_ptr() as u64),
        Some(R),
        "RELRO isn't read-only"
    );
    assert_eq!(
        rights(DATA_WORD.as_ptr() as u64),
        Some(RW),
        "the data isn't read-write"
    );
    for (i, (entry, w)) in TABLE.iter().zip(&WORDS).enumerate() {
        // SAFETY: reads the table's entry, a valid reference.
        let p = unsafe { core::ptr::read_volatile(entry) };
        assert!(core::ptr::eq(p, w), "the table's entry {i} isn't relocated");
    }
    DATA_WORD.fetch_add(1, Ordering::Relaxed);
    assert_eq!(
        DATA_WORD.load(Ordering::Relaxed),
        0x3334,
        "the data's initial value"
    );

    // A child's write to its own RELRO faults, at its first page.
    let (p, memory) = l.spawn(l.child, &[mode::RELRO], &[]);
    let (ended, reply_) = l.wait(&p);
    match ended.fault {
        kmsg::Fault::Unmapped {
            address,
            access: kmsg::Access::Write,
        } => assert_eq!(
            address,
            p.base() + l.child_relro,
            "the write faulted elsewhere"
        ),
        f => panic!("a write to RELRO: {f:?}, x0 {}", ended.regs.x[0]),
    }
    l.end(p, memory, reply_);
}

/// R3: a child's start, which it checks itself, and its block and
/// `TPIDR_EL0` as the root sees them. Besides `svc`, the child gets the
/// log ring and the initial image from root slots, named as CAPS names
/// them, and the first free slot's CNode, named as `start.slots` gave it, each
/// through the bridge; and a fresh untyped piece from a slot of that
/// CNode. The spawn engine copies each at depth 64, and the child checks
/// each one's kind.
fn child_start(l: &mut Lab<'_>) {
    let svc = l.svc.address();
    let s = l.slot();
    let piece = match l.pool.carve(12, &s) {
        Ok(p) => p,
        Err(e) => panic!("can't carve R3's piece: {e:?}"),
    };
    let caps = [
        ("svc", svc),
        ("log", l.log),
        ("image", l.image),
        ("cnode", l.cnode),
        ("piece", piece.slot),
    ];
    let (p, memory) = l.spawn(l.child, &[mode::START], &caps);
    let mut page = [0u8; PAGE as usize];
    assert!(p.block().read(0, &mut page), "can't read the child's block");
    let (tp, svc_slot) = match Block::decode(&page) {
        Ok(b) => (b.main_thread.thread_pointer, b.cap("svc")),
        Err(e) => panic!("the child's block doesn't decode: {e:?}"),
    };
    let (ended, reply_) = l.wait(&p);
    ended.passed("R3");
    assert_eq!(
        ended.regs.tpidr, tp,
        "the child's TPIDR_EL0 isn't its block's thread pointer"
    );
    assert_eq!(
        svc_slot,
        Some(16),
        "the child's svc isn't in its first named slot"
    );
    l.end(p, memory, reply_);
    l.remove(s);
}

/// R4: two children share their text; the first one's writes to its data
/// aren't the second's. R5: the dirty-tail copy's tails read zero.
fn sharing(l: &mut Lab<'_>) {
    let (a, mem_a) = l.spawn(l.child, &text_env(mode::WRITE, &l.child), &[]);
    let (ended_a, reply_a) = l.wait(&a);
    ended_a.passed("R4's writer");
    let (b, mem_b) = l.spawn(l.child, &text_env(mode::DATA, &l.child), &[]);
    let (ended_b, reply_b) = l.wait(&b);
    ended_b.passed("R4's reader");
    l.end(b, mem_b, reply_b);
    l.end(a, mem_a, reply_a);
    passed(4);

    l.run(l.dirty, &text_env(mode::DATA, &l.dirty), &[])
        .passed("R5");
}

/// R6: exit 7, and the teardown gives the job's pages back. R7: a panic
/// exits 101, with its message's address and length.
fn exits(l: &mut Lab<'_>) {
    let memory = l.memory(CHILD_BITS);
    let before = account(l.job);
    let (job_, me) = (l.job, l.me);
    let p = match l.try_spawn(l.child, job_, memory, me, &[mode::EXIT, 7], &[], None) {
        Ok(p) => p,
        Err(e) => panic!("R6's spawn: {e:?}"),
    };
    let (ended, reply_) = l.wait(&p);
    assert!(
        matches!(
            ended.fault,
            kmsg::Fault::Debug {
                event: kmsg::DebugEvent::Breakpoint,
                ..
            }
        ),
        "the exit isn't a breakpoint: {:?}",
        ended.fault
    );
    assert_eq!(ended.site.esr & 0xffff, 0x0e00, "the exit's immediate");
    assert_eq!(ended.status(), 7, "the exit status");
    l.end(p, memory, reply_);
    assert_eq!(
        account(l.job),
        before,
        "the teardown didn't give the job's pages back"
    );
    passed(6);

    // The panic's message lies on the panicking thread's stack (K81),
    // which the child's block gives.
    let (p, memory) = l.spawn(l.child, &[mode::PANIC], &[]);
    let mut page = [0u8; PAGE as usize];
    assert!(p.block().read(0, &mut page), "can't read the child's block");
    let (base, top) = match Block::decode(&page) {
        Ok(b) => (
            b.main_thread.stack_base,
            b.main_thread.stack_base + b.main_thread.stack_size,
        ),
        Err(e) => panic!("the child's block doesn't decode: {e:?}"),
    };
    let (ended, reply_) = l.wait(&p);
    l.end(p, memory, reply_);
    assert_eq!(ended.status(), aspis_rt::exit::PANIC, "the panic's status");
    let (at, len) = (ended.regs.x[1], ended.regs.x[2]);
    assert!(
        len > 0
            && len <= aspis_rt::exit::MESSAGE_LEN as u64
            && at >= base
            && at.checked_add(len).is_some_and(|end| end <= top),
        "the panic's message, {at:#x} and {len}, isn't on the stack {base:#x}..{top:#x}"
    );
}

/// R8 and R13: receives the call `p`'s child makes with `label` on `svc`,
/// carrying the scheduling context and the thread it made, configures the
/// context through `control`, and replies. Returns the slots of the
/// context, the thread and the call's reply object, which the caller
/// frees after the child's teardown.
fn serve_thread(
    l: &mut Lab<'_>,
    p: &Process,
    label: u8,
    control: SchedControl,
) -> (CSlot, CSlot, CSlot) {
    let (sc, th) = (l.slot(), l.slot());
    let call = l.make(Obj::Reply);
    let d = match endpoint::Calls::recv(
        &l.svc,
        Slot(call.address),
        &[slot_name(&sc), slot_name(&th)],
        after_ms(WAIT_MS),
    ) {
        Ok(d) => d,
        Err(e) => {
            // The child may have ended before its call: say how.
            let (ended, _) = l.wait(p);
            panic!(
                "the child didn't call: status {}, x1 {:#x}; {e:?}",
                ended.regs.x[0], ended.regs.x[1]
            );
        }
    };
    assert_eq!(
        (d.label, d.transferred),
        (u64::from(label), 2),
        "the child's call"
    );
    assert_eq!(
        (l.kind(sc.address), l.kind(th.address)),
        (Kind::SCHED_CONTEXT, Kind::THREAD),
        "what the child sent"
    );
    let ctx = Slot(sc.address);
    if let Err(e) = sched_control::Calls::configure(&control, ctx, 1_000, 10_000, 0, 0, 0) {
        panic!("can't configure the child's context: {e:?}");
    }
    let answer = reply::plain::Message::default();
    if let Err(e) = reply::Calls::reply(&Reply::from(Slot(call.address)), &answer) {
        panic!("can't reply to the child: {e:?}");
    }
    (sc, th, call)
}

/// R10: each refusal the engine makes, and that it leaves the job's
/// account and its slots as they were.
fn refusals(l: &mut Lab<'_>) {
    let (job_, me) = (l.job, l.me);
    let exit = [mode::EXIT, 0];

    // Memory too small for the skeleton.
    let small = l.memory(12);
    let before = l.state();
    let r = l.try_spawn(l.child, job_, small, me, &exit, &[], None);
    l.refused("2^12 octets", r, SpawnError::MemoryTooSmall, before);

    // Memory something is already made from.
    let used = l.memory(CHILD_BITS);
    let e = l.slot();
    if let Err(err) = untyped::Calls::retype(
        &Untyped::from(Slot(used.slot)),
        Obj::Endpoint.kind(),
        Obj::Endpoint.size_arg(),
        Slot(e.root),
        e.node_index,
        e.node_depth,
        e.offset,
        1,
    ) {
        panic!("can't make an endpoint from the memory: {err:?}");
    }
    let before = l.state();
    let r = l.try_spawn(l.child, job_, used, me, &exit, &[], None);
    l.refused("memory in use", r, SpawnError::MemoryInUse, before);
    l.remove(e);

    // Memory of another job: a child job of the root's, which owns none.
    let record = l.memory(12);
    let other = l.slot();
    if let Err(err) = job::Calls::make_child(&l.job, Slot(record.slot), other.address, 0) {
        panic!("can't make a child job: {err:?}");
    }
    let memory = l.memory(CHILD_BITS);
    let before = l.state();
    let r = l.try_spawn(
        l.child,
        Job::from(Slot(other.address)),
        memory,
        me,
        &exit,
        &[],
        None,
    );
    l.refused("another job's memory", r, SpawnError::NotJobMemory, before);

    // A file that isn't an ELF executable.
    let before = l.state();
    match l.try_spawn(l.manifest, job_, memory, me, &exit, &[], None) {
        Err(SpawnError::BadExecutable(_)) => {}
        Err(e) => panic!("the manifest as an executable: {e:?}"),
        Ok(_) => panic!("the engine took the manifest"),
    }
    assert_eq!(
        l.state(),
        before,
        "the manifest's refusal changed something"
    );

    // An object that isn't immutable.
    let mutable = l.slot();
    if let Err(err) = l.pool.make_memory(4, &mutable) {
        panic!("can't make a memory object: {err:?}");
    }
    let exe = Executable {
        object: Memory::from(Slot(mutable.address)),
        offset: 0,
        len: PAGE,
    };
    let before = l.state();
    let r = l.try_spawn(exe, job_, memory, me, &exit, &[], None);
    l.refused("a mutable object", r, SpawnError::NotImmutable, before);
    l.remove(mutable);

    // A range past the object's end, and one not on a page.
    for (what, offset) in [
        ("past the end", 1u64 << 40),
        ("off a page", l.child.offset + 8),
    ] {
        let exe = Executable { offset, ..l.child };
        let before = l.state();
        let r = l.try_spawn(exe, job_, memory, me, &exit, &[], None);
        l.refused(what, r, SpawnError::BadRange, before);
    }

    // A 65th named capability.
    let names: [[u8; 3]; 65] =
        core::array::from_fn(|i| [b'c', b'0' + (i / 10) as u8, b'0' + (i % 10) as u8]);
    let svc = l.svc.address();
    let caps: [(&str, u64); 65] =
        core::array::from_fn(|i| (core::str::from_utf8(&names[i]).unwrap_or("c"), svc));
    let before = l.state();
    let r = l.try_spawn(l.child, job_, memory, me, &exit, &caps, None);
    l.refused(
        "65 named capabilities",
        r,
        SpawnError::TooManyCapabilities,
        before,
    );

    // A caller whose maximum controlled priority is below the child's: a
    // fresh thread's is 0.
    let low = l.make(Obj::Thread);
    let before = l.state();
    let r = l.try_spawn(
        l.child,
        job_,
        memory,
        Thread::from(Slot(low.address)),
        &exit,
        &[],
        None,
    );
    l.refused("a caller of mcp 0", r, SpawnError::McpAboveCaller, before);
    l.remove(low);

    // The memory is whole after all of them: a spawn takes it.
    let p = match l.try_spawn(l.child, job_, memory, me, &exit, &[], None) {
        Ok(p) => p,
        Err(e) => panic!("the memory after the refusals: {e:?}"),
    };
    let (ended, reply_) = l.wait(&p);
    ended.passed("R10's last spawn");
    l.end(p, memory, reply_);
}

/// The scheduling controls that CAPS' `sched_control` leads to, one for each
/// core that is up, and how many there are. It names the scheduling-control
/// CNode, root slot 4: core `n`'s control is its slot `n`, `(4 << 7) | n`,
/// which resolves the root's 57 bits and the CNode's 7 (kernel
/// specification, "What the root server receives", the root CNode's slots).
fn controls(start: &Start<'_>, root: CNode) -> ([SchedControl; MAX_CORES], usize) {
    boot_cap(start, "sched_control", SCHED_CONTROL);
    let at = |n: usize| (SCHED_CONTROL << RADIX) | n as u64;
    let all = core::array::from_fn(|n| SchedControl::from(Slot(at(n))));
    let is = |n: &usize| {
        let r = cnode::Calls::identify(&root, at(*n), 64);
        r.is_ok_and(|r| r.kind == Kind::SCHED_CONTROL)
    };
    let up = (0..MAX_CORES).take_while(is).count();
    assert!(up > 0, "no scheduling control for core 0");
    (all, up)
}

/// A random number from `RNDR`, or None when the processor had none ready:
/// only where the feature word has FEAT_RNG, without which the instruction
/// is undefined.
fn rndr() -> Option<u64> {
    let (n, ok): (u64, u64);
    // SAFETY: reads a system register EL0 may read when the processor has
    // FEAT_RNG, which the caller checked; it changes only the flags.
    unsafe {
        core::arch::asm!(
            "mrs {n}, s3_3_c2_c4_0",
            "cset {ok}, ne",
            n = out(reg) n,
            ok = out(reg) ok,
            options(nomem, nostack),
        );
    }
    (ok == 1).then_some(n)
}

/// What the kernel's `root_server` test put in the UART's receive FIFO
/// (`kernel/src/root_tests.rs` holds the same octets).
const TYPED: &[u8] = b"aspis";

/// R30: the UART read (module docs).
fn serial() {
    let r = testing::uart_read();
    assert_eq!(r.octets.get(..r.len), Some(TYPED), "R30: the serial line");
    assert!(
        !r.overrun && r.octets.iter().skip(r.len).all(|&b| b == 0),
        "R30: {r:?}"
    );
    let none = testing::UartInput::default();
    assert_eq!(testing::uart_read(), none, "R30: a second read");
}

/// R31: the startup block's 1.1 records (module docs).
fn prefixes(start: &Start<'_>, l: &mut Lab<'_>) {
    // Its own: number 0, which the kernel wrote (K91), read from the mapped
    // block.
    assert_eq!(
        aspis_rt::id::request_prefix(),
        Some(spawn_prefix(0)),
        "R31: the root server's prefix"
    );
    // The feature word, which the kernel test checked against every core's
    // register: what it says works.
    let features = start.cpu_features();
    assert_eq!(features & !feature::RNG, 0, "R31: unknown features");
    if features & feature::RNG != 0 {
        let drawn = (0..100).find_map(|_| rndr());
        assert!(drawn.is_some(), "R31: RNDR gave nothing in 100 reads");
    }
    // Every piece's place (K91), aligned to its size. The kernel test
    // compared them with the capabilities.
    let Some(u) = start.block.untyped else {
        panic!("R31: no UNTYPED record");
    };
    for (k, (_, piece)) in u.iter().enumerate() {
        let at = untyped_at(start, k);
        assert!(
            at.is_some_and(|a| a.is_multiple_of(1 << piece.bits)),
            "R31: piece {k}, 2^{}, at {at:x?}",
            piece.bits
        );
    }
    assert_eq!(untyped_at(start, u.len()), None, "R31: past the last piece");

    // A child's: the prefix and the features its spawner gave it, and no
    // RANGES, which it checks itself.
    let first = spawn_prefix(l.spawned + 1);
    let mut env = [0u8; 58];
    env[0] = mode::PREFIX;
    env[1..9].copy_from_slice(&first);
    env[9..17].copy_from_slice(&features.to_le_bytes());
    l.run(l.child, &env, &[]).passed("R31's child");

    // Another's, whose prefix is replaced with its ID while it runs, as a
    // manager may (K67): once it has seen the ID, it has the new prefix.
    let (first, second) = (spawn_prefix(l.spawned + 1), *b"\x91random\x17");
    let id: [u8; 32] = core::array::from_fn(|i| 0x50 ^ i as u8);
    env[1..9].copy_from_slice(&first);
    env[17] = 1;
    env[18..26].copy_from_slice(&second);
    env[26..58].copy_from_slice(&id);
    let (mut p, memory) = l.spawn(l.child, &env, &[]);
    if let Err(e) = p.write_id(id, Some(second)) {
        panic!("R31: write_id: {e:?}");
    }
    let (ended, reply_) = l.wait(&p);
    ended.passed("R31's second child");
    l.end(p, memory, reply_);
}

/// UNTYPED's piece `k`'s physical address.
fn untyped_at(start: &Start<'_>, k: usize) -> Option<u64> {
    aspis_rt::untyped::physical(start, k)
}

/// Runs R0 to R39 (module docs).
fn main(start: &mut Start<'_>) -> u64 {
    let self_ = start.block.self_;
    let root = CNode::from(Slot(self_.root_cnode));
    let job_ = Job::from(Slot(boot_cap(start, "root_job", ROOT_JOB)));

    let given = give_piece(start, root, job_);
    passed(0);

    own_start(start, root);
    // The pool: the RAM pieces still whole, but the one given away.
    let mut pool: Pool<256> = Pool::new();
    if let Some(u) = start.block.untyped {
        for (address, piece) in u.iter() {
            let kind = cnode::Calls::identify(&root, address, 64).map_or(Kind::NONE, |r| r.kind);
            if !piece.device && address != given && kind == Kind::UNTYPED {
                pool.add(address, piece.bits, false);
            }
        }
    }
    let (control, up) = controls(start, root);
    let control = &control[..up];
    let mut l = lab(start, pool, control);
    runtime(start, root);
    passed(1);

    segments(start, &mut l);
    passed(2);

    child_start(&mut l);
    passed(3);

    sharing(&mut l);
    passed(5);

    exits(&mut l);
    passed(7);

    // R8: a child makes a thread, and sends its context and the thread to
    // the root, which configures the context and replies.
    let svc = l.svc.address();
    let (p, memory) = l.spawn(l.child, &[mode::THREAD], &[("svc", svc)]);
    let (sc, th, call) = serve_thread(&mut l, &p, mode::THREAD, control[0]);
    let (ended, reply_) = l.wait(&p);
    ended.passed("R8");
    passed(8);

    // R9: a child reads its main context's consumed time.
    l.run(l.child, &[mode::CONSUMED], &[]).passed("R9");
    passed(9);

    refusals(&mut l);
    passed(10);

    // R11: the ID, written after the start.
    let id: [u8; 32] = core::array::from_fn(|i| 0xa0 ^ i as u8);
    let mut env = [0u8; 33];
    env[0] = mode::ID;
    if let Some(e) = env.get_mut(1..) {
        e.copy_from_slice(&id);
    }
    let (mut q, mem_q) = l.spawn(l.child, &env, &[]);
    if let Err(e) = q.write_id(id, None) {
        panic!("write_id: {e:?}");
    }
    let (ended_q, reply_q) = l.wait(&q);
    ended_q.passed("R11");
    l.end(q, mem_q, reply_q);
    passed(11);

    // R12: tearing R8's child down removes the thread it made, and the
    // root's copies of that thread and its context with it.
    l.end(p, memory, reply_);
    assert_eq!(
        (l.kind(sc.address), l.kind(th.address)),
        (Kind::NONE, Kind::NONE),
        "R12: the child's thread outlived its teardown"
    );
    l.spawner.slots().free(&sc);
    l.spawner.slots().free(&th);
    l.remove(call);
    passed(12);

    // R13: a child's second thread panics while its main thread waits.
    // The fault is an exit, from the child, but the main thread isn't at
    // its `brk`, so the status is unknown, not the main thread's `x0`.
    let (p, memory) = l.spawn(l.child, &[mode::THREAD_PANIC], &[("svc", svc)]);
    let (sc, th, call) = serve_thread(&mut l, &p, mode::THREAD_PANIC, control[0]);
    let (ended, reply_) = l.wait(&p);
    assert_eq!(
        ended.ending(),
        Ending::Elsewhere,
        "R13: a second thread's panic, at pc {:#x}, read as the main thread's (at {:#x}, x0 {})",
        ended.site.pc,
        ended.regs.pc,
        ended.regs.x[0]
    );
    l.end(p, memory, reply_);
    l.spawner.slots().free(&sc);
    l.spawner.slots().free(&th);
    l.remove(call);
    passed(13);

    debugging::run(&mut l, control[0]);
    calls::run(&mut l, &mut start.slots, control);

    serial();
    passed(30);

    prefixes(start, &mut l);
    passed(31);

    dma::run(start, &mut l);

    calls::run_bodies(&mut l, &mut start.slots, control);

    calls::run_passive(&mut l, &mut start.slots, control);

    paged::run(&mut l);
    passed(50);

    testing::report(DONE);
    testing::end()
}

aspis_rt::entry!(main, panic = aspis_rt::testing::fail);
