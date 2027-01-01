// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ASPIS spawn engine (ADR 0060, rule 2; kernel specification,
//! "Native spawn and program loading"; C17b).
//!
//! Native spawn is a builder session (decision 28): [`Spawner::begin`]
//! opens one with the executable, the memory and the caller's thread;
//! [`Session::add`] names initial capabilities; [`Session::environment`]
//! gives the environment block, [`Session::namespace`] the namespace;
//! [`Session::start`] runs the loading steps and starts the process. This crate is that engine, as a Rust interface:
//! the root server (C19) and the process manager (C49) serve the session
//! over IPC on top of it.
//!
//! ```ignore
//! let mut s = spawner.begin(Begin {
//!     executable: Executable { object, offset, len },
//!     job,                      // the spawner's own job capability (K62)
//!     memory: Piece { slot, bits }, // fresh untyped memory of that job
//!     caller_thread,            // the caller's thread, no rights needed (K63)
//!     memory_endpoint: None,
//!     manager_session: Some(session), // or None: a process that has none
//!     give_untyped: true,       // K64; false leaves the rest unused
//!     own_job: None,            // or Some(child job), to debug or dump it
//! })?;
//! s.add(&[("log", log), ("svc", svc)])?; // each named at depth 64
//! s.environment(bytes)?;
//! s.namespace(None, &[Prefix { path: b"/", cap: "svc", grant: true }])?;
//! let p = s.start(Start {
//!     priority, mcp, sc: Sched { core, budget, period }, id: None,
//!     request_prefix: spawn_prefix(n), // n: this spawner's nth process, from 1 (K91)
//! })?;
//! // p.write_id(id, None) later (K67); spawner.teardown(p) when it ends (K81)
//! ```
//!
//! **Begin** checks, in this order, before anything is made:
//!
//! 1. the executable: `memory/info` must show the immutable flag (ADR
//!    0060, rule 2) and a kind other than pager-backed (K82), and
//!    `[offset, offset + len)` must start on a page and lie inside the
//!    object, else [`SpawnError::NotImmutable`],
//!    [`SpawnError::PagerBacked`] or [`SpawnError::BadRange`]. The engine maps that range read-only into
//!    its window and runs [`aspis_elf::plan`] over it (loading step 1;
//!    K79, K66). The executable is a memory object and a range in it,
//!    since the initial image is one object (ADR 0037, rule 4);
//! 2. the memory: `job/owns` on the spawner's job must say it is the
//!    job's or a descendant's, else [`SpawnError::NotJobMemory`] (K62).
//!    With [`Begin::own_job`], `job/owns` on that job must say so too,
//!    else [`SpawnError::NotJobMemory`]; and `job/list_threads` and
//!    `job/list_children` on it, with an empty path and no yields, must
//!    find no thread and no child, else [`SpawnError::OwnJobInUse`]
//!    ("A job of the process's own", below);
//! 3. the skeleton must fit the memory, else
//!    [`SpawnError::MemoryTooSmall`] ([`skeleton`]).
//!
//! Then it **takes the memory whole**: it retypes one untyped child of the
//! memory's full size into a slot of its own. The kernel resets untyped
//! memory only when nothing derives from it, and copying an untyped
//! capability marks its source full, so this succeeds only if nothing was
//! made from the memory or from a copy of it, else
//! [`SpawnError::MemoryInUse`]. Everything the spawn makes is made from
//! that child, so the skeleton's place is known exactly, and tearing the
//! process down revokes the child alone: the caller's capability is left
//! as it was, with no children.
//!
//! All of this holds when [`Begin::memory`] states the memory's true size,
//! which the engine trusts, since no kernel call reports one. With a size
//! below the true one, the child covers only part of the memory, placed at
//! its watermark when something was made from it, so the engine can't
//! detect earlier use, and after teardown the memory may still have
//! children; everything stays in the caller's memory and job. With a size
//! above it, the retype finds no room, and the engine reports
//! [`SpawnError::MemoryInUse`].
//!
//! **Start** runs loading steps 2 to 10 ([`Step`]):
//!
//! 2. the skeleton ([`skeleton::order`]): the root CNode, the address
//!    space, the main thread, every memory object's record, the main
//!    scheduling context and the ID eventcount; then, with
//!    `give_untyped`, the rest of the memory as untyped pieces in the
//!    child's slots (K64). Right after, the thread's maximum controlled
//!    priority and priority are set against the caller's thread (K63): a
//!    value above the caller's is [`SpawnError::McpAboveCaller`] or
//!    [`SpawnError::PriorityAboveCaller`]. Then its spaces are set;
//! 3. each `PT_LOAD` ([`skeleton::Load`]): a read-only segment whose
//!    memory is all file data mapped in place, any other as a clone of
//!    its file pages, with its own rights. Through the
//!    engine's own window onto the clone, it zeroes the last page's tail
//!    past the file data where it doesn't read zero (K66), and writes each
//!    relocation (K79); a relocation whose octets lie past the file pages
//!    is written into the segment's anonymous object (step 4), through a
//!    window onto that object. In the process, the RELRO pages are mapped
//!    read-only from the start, in the clone and the anonymous object
//!    alike: the writes went through the windows, so the process's mapping
//!    never needs write;
//! 4. the zero-filled pages past each clone, an anonymous object mapped
//!    after it: its pages inside RELRO read-only, the rest with the
//!    segment's rights;
//! 5. the start area ([`aspis_startup_block::layout`]): the stack; the IPC
//!    buffer, touched and registered; the thread-pointer area, whose
//!    thread control block holds 0 and the IPC buffer's address, and the
//!    `PT_TLS` template after it, copied from the relocated image (K65);
//! 6. the kernel interface library: its read-only data, then exactly its
//!    code, read-only and executable (ADR 0059, rule 3; K60);
//! 7. the environment, read-only, and the startup block, written through
//!    a window and mapped read-only (K65), with the request-ID prefix the
//!    caller chose ([`Start::request_prefix`]; K91), the spawner's own
//!    feature word ([`Config::cpu_features`]) and the namespace the caller
//!    gave ([`Session::namespace`]), and never RANGES: no spawned process
//!    learns a physical address (K91). The engine keeps its window
//!    onto the block for the process's life, for [`Process::write_id`]
//!    (K67);
//! 8. the capabilities, in the child's CNode (below);
//! 9. the thread: its fault endpoint, a badged copy of the spawner's; its
//!    scheduling context, configured through the spawner's scheduling
//!    control for the core, whose share check runs against the job, and
//!    bound; its program counter at the entry point, its stack pointer,
//!    and `x0` the startup block's address. `TPIDR_EL0` stays 0: the
//!    runtime sets the main thread's from the block (ADR 0060, rule 4);
//! 10. resume. The spawner keeps capabilities of its own for the
//!     process's life: the main thread's, the main scheduling context's
//!     (K64; for [`Process::sched_context`]), the ID eventcount's and the
//!     address space's, each with every right; a read-only copy of the
//!     executable's, a child of the caller's; and, with
//!     [`Begin::own_job`], a copy of the job's. It deletes the rest of its
//!     copies. The last three are what a debugger's manager needs
//!     ([`debug`]; ADR 0061, rule 4).
//!
//! Every object, mapping and capability a failed spawn made is gone when
//! the error returns, and the caller's capabilities are as they were: the
//! engine revokes and deletes its child of the memory, which reaches
//! everything made from it, and deletes the one capability it made from
//! elsewhere, the badged fault endpoint. Dropping a session does the same.
//!
//! **Naming capabilities.** [`Session::add`]'s addresses,
//! [`Begin::memory_endpoint`] and [`Begin::manager_session`] are copied at
//! step 8 by a CNode operation, which names its source at exactly 64 bits
//! from the spawner's root. So each must be an address that names its slot at depth 64: any slot of
//! a spawned process's root or of a CNode that resolves the last bits,
//! but not a root-server root slot `r << 7`, which resolves after 57; the
//! root server names one through the bridge, `(34 << 7) | r`, as its
//! startup block's CAPS does and aspis-rt's `Slots::from_self` gives its
//! slots (kernel specification, "What the root server receives").
//! Otherwise step 8's copy fails, and the spawn with it.
//!
//! The copy is a derivation (`kcap::derive`), so a capability that can't
//! be derived can't be given, and the spawn fails at step 8 as
//! `SpawnError::Kernel` after the skeleton, loads and mappings were made,
//! which its cleanup undoes: interrupt control, as in seL4, and an
//! untyped piece that has children. Giving an untyped piece leaves the
//! spawner's own capability to it full, as any copy of untyped memory
//! does, so the spawner's pool learns at its next retype from it that it
//! is spent (kernel specification K65, the spawn's arguments).
//!
//! **A spawned child's CNode** has radix 8 and a guard of 56 bits, so it
//! resolves all 64 bits in one level: slot `s` is capability address `s`,
//! and every slot, CNodes included, can be invoked ([`slot`]). The spawner
//! may choose a larger one, up to radix 12 ([`Session::set_table_bits`]).
//! The guard is then as much shorter, so all of this holds, and only the
//! free slots are more: the process can't make its table larger later.
//!
//! | Slot | Holds |
//! |---|---|
//! | 1 | the root CNode itself, with its guard |
//! | 2 | the address space, read and write |
//! | 3 | the main thread, no rights (K63) |
//! | 4 | a copy of the main scheduling context, bound (K64) |
//! | 5 | the badged fault endpoint, write and grant |
//! | 6 | the manager session, when given, with its badge and rights |
//! | 7 | the ID eventcount, read (K67) |
//! | 8 | the job's memory endpoint, when given |
//! | 16 to 79 | the named capabilities, in `add` order |
//! | 80 to 127 | the untyped pieces (K64) |
//! | 128 | the first free slot |
//!
//! **Ending.** A process ends with a deliberate fault, `brk #0x0e00` with
//! its status in `x0` (K81), which reaches the spawner's fault endpoint
//! with the process's badge; [`Spawner::teardown`] then suspends the main
//! thread and revokes the memory's child, which reaches every object made
//! from it, the process's own threads included. Every thread of the
//! process shares that badge, so the manager reads the status with
//! [`aspis_rt::exit::ending`]: from the main thread's registers
//! ([`Process::thread`]), and only when the main thread is stopped at the
//! fault's `brk`. Another thread's exit or panic still ends the process,
//! with its status unknown.
//!
//! **What the engine trusts its caller with.** The caller keeps its
//! capabilities to the executable and the memory, and the engine's windows
//! derive from them: the executable's window and the clones' windows
//! during a session, and the startup block's window for the process's
//! life ([`Process::write_id`]). Revoking either capability, or one it
//! derives from, unmaps those windows (ADR 0057, rule 3), and the engine's
//! next access to one faults in the spawner's own thread. So the caller
//! must not revoke the executable while a session or a process made from
//! it lives, since the process's [`Process::executable`] copy derives
//! from it and a debugger's private clone is made from that copy (ADR
//! 0061, rule 4), nor the memory while a session or a process made from
//! it lives. It also trusts the
//! memory's stated size ("Begin", above). In C17b every caller
//! is the spawner's own code. A spawner that serves callers it doesn't
//! trust, the process manager (C49), must first remove this dependency
//! (kernel specification, K83).
//!
//! **A job of the process's own** (ADR 0060, rule 7; ADR 0058, rule 9;
//! ADR 0061, rule 4). The kernel can't tell whether two capabilities name
//! one object (kernel specification K11), so a manager can't pick one
//! process's threads out of a job that holds others. A manager that may
//! debug or dump a process spawns it into a child job made for it alone,
//! [`Begin::own_job`]: `job/make_child` from the manager's job, with memory
//! carved for it, and [`Begin::memory`] that job's. Begin checks what the
//! kernel can observe: the memory is that job's, and the job holds no
//! thread and no child yet, which also refuses the spawner's own job,
//! since it holds the spawner's threads. [`Process`] keeps a copy of the
//! job's capability, and [`debug`] stops, lists, attaches to and detaches
//! from the process through it alone. The caller must spawn nothing else
//! into that job, and must not make threads or jobs in it: a second spawn
//! into it fails [`SpawnError::OwnJobInUse`] anyway, since the first made
//! its main thread.
//!
//! The crate has no `unsafe` code: its windows lie in [`aspis_rt::window::Area`]s
//! its user vouched for once, in [`Config`].

#![no_std]
#![forbid(unsafe_code)]
#![allow(clippy::result_large_err, clippy::large_enum_variant)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

pub mod apart;
pub mod debug;
pub mod pages;
pub mod skeleton;
mod windows;

use core::ops::Range;
use core::sync::atomic::{Ordering, fence};

use aspis_elf::{MAX_LOADS, PF_R, PF_W, PF_X, Plan, page_up};
use aspis_interfaces::aspis::kernel::{
    address_space::v1 as space, cnode::v1 as cnode, eventcount::v1 as eventcount, job::v1 as job,
    memory::v1 as memory, sched_control::v1 as sched_control, thread::v1 as thread,
    untyped::v1 as untyped,
};
use aspis_rt::kernel::{
    AddressSpace, CNode, Endpoint, Eventcount, Job, Memory, SchedContext, SchedControl, Thread,
    Untyped,
};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::untyped::{Object, Piece};
use aspis_rt::window::{Area, NO_PAGER_TIMEOUT, Rw, WindowError};
use aspis_startup_block::layout::{
    BLOCK, DEFAULT_STACK, ENVIRONMENT_BASE, IPC_BUFFER, LIBRARY_BASE, PROGRAM_BASE, STACK_GUARD,
    StartArea, TCB_IPC_BUFFER,
};
use aspis_startup_block::{
    Cap, Environment, ID_LEN, ID_OCTETS, ID_PRESENT, Id, Image, MAX_CAPS, MAX_PREFIXES, MainThread,
    PREFIX_LEN, SelfRecord, Systype, Writer, is_name, namespace,
};
use idl_rt::error::{CallError, ErrorKind};
use idl_rt::kernel::Slot;

use skeleton::{DEFAULT_TABLE_BITS, Load, MAX_PIECES, Records, TABLE_BITS, guard_size};
use windows::Windows;

/// A page.
const PAGE: u64 = 4096;

/// The largest environment block: 1 GiB.
pub const MAX_ENVIRONMENT: u64 = 1 << 30;

/// The slots of a spawned child's root CNode (crate docs). Each is also
/// the slot's capability address in the child.
pub mod slot {
    pub const ROOT_CNODE: u64 = 1;
    pub const ADDRESS_SPACE: u64 = 2;
    pub const MAIN_THREAD: u64 = 3;
    pub const MAIN_SC: u64 = 4;
    pub const FAULT_ENDPOINT: u64 = 5;
    /// The manager session's, when the spawner gives one (ADR 0072, rule 5).
    pub const SESSION: u64 = 6;
    pub const ID_EVENTCOUNT: u64 = 7;
    pub const MEMORY_ENDPOINT: u64 = 8;
    /// The first named capability's.
    pub const FIRST_CAP: u64 = 16;
    /// The first untyped piece's.
    pub const FIRST_UNTYPED: u64 = 80;
    /// SELF's first free slot.
    pub const FIRST_FREE: u64 = 128;
}

// The default program base keeps every segment's alignment (K79).
const _: () = assert!(PROGRAM_BASE.is_multiple_of(aspis_elf::MAX_ALIGN));
const _: () = assert!(slot::FIRST_CAP + MAX_CAPS as u64 == slot::FIRST_UNTYPED);
const _: () = assert!(slot::FIRST_UNTYPED + MAX_PIECES as u64 == slot::FIRST_FREE);
const _: () = assert!(slot::FIRST_FREE < 1 << *TABLE_BITS.start());

/// `cnode/mint`'s data for the child's root CNode, of this radix: a guard of
/// 0 for the other bits (the guard's size in bits 0 to 5, its value from bit
/// 6).
fn guard_data(table_bits: u8) -> u64 {
    guard_size(table_bits).into()
}

/// Capability rights (`aspis.kernel.cnode`).
mod rights {
    use super::cnode::types::Rights;
    pub const NONE: Rights = Rights(0);
    pub const READ: Rights = Rights::READ;
    pub const READ_WRITE: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);
    pub const WRITE_GRANT: Rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);
    /// Every right: a copy keeps whatever its source has.
    pub const ALL: Rights =
        Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0 | Rights::GRANT_REPLY.0);
}

/// Mapping rights (`aspis.kernel.memory`).
mod map {
    use super::memory::types::MapRights;
    pub const R: MapRights = MapRights::READ;
    pub const RW: MapRights = MapRights(MapRights::READ.0 | MapRights::WRITE.0);
    pub const RX: MapRights = MapRights(MapRights::READ.0 | MapRights::EXECUTE.0);
}

/// `memory/info`'s immutable flag.
const IMMUTABLE: u64 = aspis_rt::window::IMMUTABLE;

/// Each interface's call error.
pub type UntypedError = CallError<'static, untyped::errors::Error<'static>>;
pub type MemoryError = CallError<'static, memory::errors::Error<'static>>;
pub type CNodeError = CallError<'static, cnode::errors::Error<'static>>;
pub type SpaceError = CallError<'static, space::errors::Error<'static>>;
pub type ThreadError = CallError<'static, thread::errors::Error<'static>>;
pub type SchedControlError = CallError<'static, sched_control::errors::Error<'static>>;
pub type JobError = CallError<'static, job::errors::Error<'static>>;
pub type EventcountError = CallError<'static, eventcount::errors::Error<'static>>;

/// A kernel call that failed, by its interface.
#[derive(Clone, Debug, PartialEq)]
pub enum KernelError {
    Untyped(UntypedError),
    Memory(MemoryError),
    CNode(CNodeError),
    Space(SpaceError),
    Thread(ThreadError),
    SchedControl(SchedControlError),
    Job(JobError),
    Eventcount(EventcountError),
    /// A window's map, or its `memory/info`.
    Window(WindowError),
}

macro_rules! from_error {
    ($($t:ty => $v:ident),* $(,)?) => {
        $(impl From<$t> for KernelError {
            fn from(e: $t) -> KernelError {
                KernelError::$v(e)
            }
        })*
    };
}

from_error!(
    UntypedError => Untyped,
    MemoryError => Memory,
    CNodeError => CNode,
    SpaceError => Space,
    ThreadError => Thread,
    SchedControlError => SchedControl,
    JobError => Job,
    EventcountError => Eventcount,
    WindowError => Window,
);

/// The loading step a kernel call failed in (crate docs; kernel
/// specification, "Native spawn and program loading").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// 1: the executable's and the memory's checks.
    Check = 1,
    /// 2: the skeleton, the untyped pieces, and the thread's priorities
    /// and spaces.
    Skeleton = 2,
    /// 3: the segments and their relocations.
    Segments = 3,
    /// 4: the zero-filled pages past the segments.
    ZeroPages = 4,
    /// 5: the stack, the IPC buffer and the thread-pointer area.
    StartArea = 5,
    /// 6: the kernel interface library.
    Library = 6,
    /// 7: the environment and the startup block.
    Block = 7,
    /// 8: the capabilities.
    Capabilities = 8,
    /// 9: the thread's fault endpoint, scheduling context and registers.
    Thread = 9,
    /// 10: the spawner's own copies given up, and the resume.
    Resume = 10,
}

impl Step {
    /// Its number, 1 to 10.
    pub fn number(self) -> u8 {
        self as u8
    }
}

/// Why a spawn failed. Nothing it made is left, and the caller's
/// capabilities are as they were (crate docs). C49 maps these to an IDL
/// enum when it writes the session's interface.
#[derive(Clone, Debug, PartialEq)]
pub enum SpawnError {
    /// `aspis-elf` refused the executable (K79, K66).
    BadExecutable(aspis_elf::Error),
    /// The executable's object isn't immutable (ADR 0060, rule 2).
    NotImmutable,
    /// The executable's object is pager-backed. Its pager may supply its
    /// pages again with other octets, and the engine's own reads would
    /// wait on it, so the engine refuses it until C49 settles how a
    /// spawner reads such an executable (kernel specification, K82).
    PagerBacked,
    /// The executable's offset isn't a multiple of a page, its length is
    /// 0, or its range passes the object's end.
    BadRange,
    /// The memory isn't the job's or a descendant's (K62).
    NotJobMemory,
    /// The skeleton doesn't fit the memory, or the memory's size isn't an
    /// untyped piece's, 2^12 to 2^47 octets. Found before any retype.
    MemoryTooSmall,
    /// Something was already made from the memory, or from a copy of it:
    /// the engine takes it whole, so it must be fresh. The kernel reports
    /// a stated size above the memory's true one the same way, as no room
    /// (crate docs, "Begin").
    MemoryInUse,
    /// The capability table's size isn't in
    /// [`TABLE_BITS`](skeleton::TABLE_BITS).
    BadTable,
    /// More than 64 named capabilities.
    TooManyCapabilities,
    /// A name isn't a `label` of 1 to 32 octets (`grammars/names.abnf`;
    /// K65).
    BadName,
    /// A name repeats.
    DuplicateName,
    /// More than 8 namespace prefixes. A larger table goes in a memory
    /// object of the caller's, given as a named capability (ADR 0078, rule
    /// 10).
    TooManyPrefixes,
    /// A prefix isn't a clean absolute path of 1 to 48 octets
    /// ([`aspis_startup_block::namespace::is_prefix`]).
    BadPrefix,
    /// A prefix repeats.
    DuplicatePrefix,
    /// A prefix names a capability that [`Session::add`] wasn't given.
    NoSuchCapability,
    /// The startup block wouldn't fit a page.
    BlockTooLarge,
    /// The startup block's writer refused a record, which the engine's own
    /// checks should have kept from happening.
    Block(aspis_startup_block::Error),
    /// The environment block is past [`MAX_ENVIRONMENT`].
    EnvironmentTooLarge,
    /// The new thread's maximum controlled priority is above the caller's
    /// thread's (K63). The thread was made, then removed.
    McpAboveCaller,
    /// Its priority is above the caller's thread's maximum controlled
    /// priority (K63).
    PriorityAboveCaller,
    /// No scheduling control for the core asked for.
    BadCore,
    /// The spawner's window has no room for the executable and the
    /// session's windows, or for another startup block page.
    WindowTooSmall,
    /// The spawner has no free slot left.
    NoSlots,
    /// [`Begin::own_job`] already holds a thread or a child job: it isn't
    /// a job made for this process alone (crate docs, "A job of the
    /// process's own").
    OwnJobInUse,
    /// Any other kernel call's failure, in the loading step named.
    Kernel { step: Step, error: KernelError },
}

/// One prefix of a process's namespace, as its spawner gives it
/// ([`Session::namespace`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix<'b, 'c> {
    /// The path: absolute, clean, 48 octets at most
    /// ([`aspis_startup_block::namespace::is_prefix`]).
    pub path: &'b [u8],
    /// The name of the capability it leads to, one that [`Session::add`] was
    /// given.
    pub cap: &'c str,
    /// Whether the capability is a bind grant, and not a session of the
    /// directory at the prefix.
    pub grant: bool,
}

/// What fills a namespace's unused places.
const NO_PREFIX: namespace::Prefix<'static> = namespace::Prefix {
    path: &[],
    cap: 0,
    grant: false,
};

/// The [`SpawnError::Kernel`] of `e`, in `step`.
fn at<E: Into<KernelError>>(step: Step) -> impl FnOnce(E) -> SpawnError {
    move |e| SpawnError::Kernel {
        step,
        error: e.into(),
    }
}

/// Why [`Process::write_id`] failed.
#[derive(Clone, Debug, PartialEq)]
pub enum IdError {
    /// The process has its ID already: the record changes once (K67).
    Present,
    /// The eventcount's advance failed. The ID is written.
    Advance(EventcountError),
}

/// The kernel interface library, as the spawner maps it into each
/// process (ADR 0059, rule 3; K60): its memory object, whose read-only
/// data comes first and its code after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Library {
    /// The library's memory object, with the read right.
    pub object: Memory,
    /// Its read-only pages, from its start to its code segment.
    pub data_pages: u64,
    /// Its code segment's pages.
    pub code_pages: u64,
}

/// What a spawner holds of its own (decision 28).
#[derive(Debug)]
pub struct Config<'a> {
    /// Free slots of the spawner's own capability space, for the objects
    /// it makes and the copies it keeps. Each must be invocable at depth
    /// 64: a slot whose address resolves its last bit at the slot itself.
    pub slots: Slots,
    /// A range of the spawner's address space for the session's windows:
    /// the executable, the clones it writes, the thread-pointer area, the
    /// IPC buffer and the environment. Its address range only: the windows
    /// map no memory of the spawner's.
    pub window: Area,
    /// A range for the startup blocks' windows, one page each, kept for
    /// each process's life: its pages are the most processes it can have
    /// at once.
    pub blocks: Area,
    /// The scheduling control of each core, by core number.
    pub sched_control: &'a [SchedControl],
    /// The spawner's fault endpoint, unbadged, with write and grant: each
    /// process's main thread gets a copy badged for it. Its address must
    /// name its slot at depth 64, since the badged copy is minted from it
    /// (crate docs, "Naming capabilities").
    pub fault_endpoint: Endpoint,
    /// The kernel interface library.
    pub library: Library,
    /// The processor features every core has
    /// (`aspis_startup_block::feature`), from the spawner's own startup
    /// block (`aspis_rt::start::Start::cpu_features`): the engine copies the
    /// word into each process's block.
    pub cpu_features: u64,
}

/// The startup block pages given back, kept for reuse.
const FREE_BLOCKS: usize = 64;

/// The spawn engine, over the spawner's own resources (crate docs).
#[derive(Debug)]
pub struct Spawner<'a> {
    slots: Slots,
    /// The session's windows' area; a session holds it while it lives.
    window: Option<Area>,
    /// The block pages never given yet.
    blocks: Option<Area>,
    /// Block pages given back.
    free_blocks: [Option<Area>; FREE_BLOCKS],
    sched_control: &'a [SchedControl],
    fault_endpoint: Endpoint,
    library: Library,
    cpu_features: u64,
    /// The next process's badge.
    next_badge: u64,
}

impl<'a> Spawner<'a> {
    /// A spawner over `c`.
    pub fn new(c: Config<'a>) -> Spawner<'a> {
        Spawner {
            slots: c.slots,
            window: Some(c.window),
            blocks: Some(c.blocks),
            free_blocks: [const { None }; FREE_BLOCKS],
            sched_control: c.sched_control,
            fault_endpoint: c.fault_endpoint,
            library: c.library,
            cpu_features: c.cpu_features,
            next_badge: 1,
        }
    }

    /// The spawner's slots, for what it makes besides spawns.
    pub fn slots(&mut self) -> &mut Slots {
        &mut self.slots
    }

    /// Sets the badge of the next process, in place of the one after the
    /// last. A spawner whose badges say what the process is, and not only
    /// that it is another one, sets each before the spawn. No two processes
    /// alive may have the same one, and 0 would be no badge.
    pub fn set_next_badge(&mut self, badge: u64) {
        self.next_badge = badge;
    }

    /// Whether a startup block page is free.
    fn has_block_page(&self) -> bool {
        self.free_blocks.iter().any(Option::is_some) || self.blocks.is_some()
    }

    /// A startup block page's area.
    fn block_page(&mut self) -> Option<Area> {
        if let Some(a) = self.free_blocks.iter_mut().find_map(Option::take) {
            return Some(a);
        }
        let (page, rest) = self.blocks.take()?.split(1).ok()?;
        self.blocks = rest;
        Some(page)
    }

    /// Gives a block page back. With no room to keep it, its address range
    /// is dropped, which wastes it and nothing else.
    fn give_block_page(&mut self, a: Area) {
        if let Some(f) = self.free_blocks.iter_mut().find(|f| f.is_none()) {
            *f = Some(a);
        }
    }

    /// Opens a spawn session (crate docs, "Begin").
    pub fn begin<'s, 'b>(&'s mut self, b: Begin) -> Result<Session<'s, 'a, 'b>, SpawnError> {
        let e = b.executable;
        // 1. The executable: immutable, no pager behind it, and the range
        // inside the object, before anything is mapped (ADR 0060, rule 2;
        // K82).
        let info = memory::Calls::info(&e.object).map_err(at(Step::Check))?;
        if info.flags & IMMUTABLE == 0 {
            return Err(SpawnError::NotImmutable);
        }
        if aspis_rt::window::pager_backed(info.flags) {
            return Err(SpawnError::PagerBacked);
        }
        let pages = executable_pages(&e, info.pages).ok_or(SpawnError::BadRange)?;
        if !self.has_block_page() {
            return Err(SpawnError::WindowTooSmall);
        }
        let area = self.window.take().ok_or(SpawnError::WindowTooSmall)?;
        let mut windows = Windows::new(area);
        let planned = (|| {
            let w = windows.take(pages).ok_or(SpawnError::WindowTooSmall)?;
            windows
                .map_ro(w, e.object, e.offset / PAGE)
                .map_err(at(Step::Check))?;
            aspis_elf::plan(windows.file(e.len)).map_err(SpawnError::BadExecutable)
        })();
        let plan = match planned {
            Ok(p) => p,
            Err(err) => {
                self.window = windows.close().0;
                return Err(err);
            }
        };
        let mut s = Session {
            spawner: self,
            b,
            plan,
            area: StartArea {
                block: BLOCK,
                ipc_buffer: IPC_BUFFER,
                tp_base: 0,
                tp_pages: 0,
                stack_base: 0,
                stack_size: 0,
                guard_size: 0,
            },
            zero_windows: [false; MAX_LOADS],
            need: 0,
            table_bits: DEFAULT_TABLE_BITS,
            windows,
            memory: None,
            held: Held::new(),
            caps: [(&[], 0); MAX_CAPS],
            ncaps: 0,
            environment: &[],
            systype: None,
            prefixes: [NO_PREFIX; MAX_PREFIXES],
            nprefixes: 0,
            block: None,
        };
        // From here, dropping the session undoes what it did.
        s.check()?;
        s.take_memory()?;
        Ok(s)
    }

    /// Ends a process (K81): suspends its main thread, unmaps the
    /// spawner's window onto its startup block, and revokes and deletes
    /// the memory's child, which reaches every object made from it, the
    /// process's own threads included. The caller's memory capability then
    /// has no children, when [`Begin::memory`] stated its true size: it is
    /// free again (crate docs, "Begin"). It also deletes the spawner's
    /// copies of the executable and of the own job. Every step runs even
    /// if one fails; the first failure is returned, and a slot whose
    /// capability couldn't be removed isn't reused. A debug session on the
    /// process must be detached first ([`debug::detach`]): its clone and
    /// its copies lie outside the process's memory.
    ///
    /// It takes as long as there is memory to clear. [`apart`] has another way,
    /// for a spawner that may not wait for that.
    pub fn teardown(&mut self, p: Process) -> Result<(), KernelError> {
        let mut first: Result<(), KernelError> = Ok(());
        let mut note = |r: Result<(), KernelError>| {
            if first.is_ok() {
                first = r;
            }
        };
        note(thread::Calls::suspend(&p.thread()).map_err(KernelError::from));
        match p.block.unmap() {
            Ok(a) => self.give_block_page(a),
            Err(e) => note(Err(e.into())),
        }
        let mut held = Held::new();
        held.push(p.thread, Origin::Memory);
        held.push(p.sched_context, Origin::Memory);
        held.push(p.eventcount, Origin::Memory);
        held.push(p.address_space, Origin::Memory);
        held.push(p.executable, Origin::Separate);
        if let Some(j) = p.own_job {
            held.push(j, Origin::Separate);
        }
        note(release(&mut self.slots, &mut held, Some(p.memory)));
        first
    }
}

/// The executable's pages from its offset, if its range is page-aligned
/// at its start, not empty, and inside an object of `object_pages` pages.
fn executable_pages(e: &Executable, object_pages: u64) -> Option<u64> {
    if !e.offset.is_multiple_of(PAGE) || e.len == 0 {
        return None;
    }
    let end = e.offset.checked_add(e.len)?;
    if end > object_pages.checked_mul(PAGE)? {
        return None;
    }
    Some(page_up(e.len)? / PAGE)
}

/// An executable: an immutable memory object, and the range of it that
/// holds the ELF file (crate docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Executable {
    /// The object, with the read right.
    pub object: Memory,
    /// The file's offset in the object, a multiple of a page.
    pub offset: u64,
    /// The file's length.
    pub len: u64,
}

/// What a session begins with (crate docs; K62, K63).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Begin {
    /// The executable. The caller must not revoke its capability while the
    /// session or the process lives: that would unmap the engine's window
    /// onto it, and cut the process's [`Process::executable`] copy (crate
    /// docs, "What the engine trusts its caller with"; K83). Its address
    /// must name its slot at depth 64, since the spawner keeps a copy
    /// (crate docs, "Naming capabilities").
    pub executable: Executable,
    /// The spawner's own job capability, with read: the job the memory
    /// must belong to, it or a descendant (K62).
    pub job: Job,
    /// Fresh untyped memory, whole, and its true size: everything the
    /// process is made from. The engine trusts the size, since no kernel
    /// call reports one (crate docs, "Begin"). The caller keeps it, and must not revoke it while the
    /// session or the process lives: that would unmap the engine's windows
    /// onto it (crate docs, "What the engine trusts its
    /// caller with"; K83).
    pub memory: Piece,
    /// The caller's own thread, no rights needed: the authority the new
    /// thread's priorities are set against (K63).
    pub caller_thread: Thread,
    /// The job's memory endpoint, if it has one (ADR 0058, rule 6), at an
    /// address that names its slot at depth 64 (crate docs, "Naming
    /// capabilities").
    pub memory_endpoint: Option<Endpoint>,
    /// The process's session with its manager (ADR 0072, rule 5), at an
    /// address that names its slot at depth 64 (crate docs, "Naming
    /// capabilities"): a badged capability to the manager's endpoint. The
    /// process gets a copy with the same badge and rights, so a revoke of
    /// this one ends the process's too. None gives the process no session.
    pub manager_session: Option<Endpoint>,
    /// Whether the memory past the skeleton is given to the process as
    /// untyped pieces (K64), or left unused. Unused memory stays in the
    /// spawner's full-size child until teardown: the caller can't make
    /// anything from it either, so a caller that wants to keep memory
    /// passes a smaller piece (K64).
    pub give_untyped: bool,
    /// A child job made for this process alone, with the read and write
    /// rights, at an address that names its slot at depth 64: one the
    /// caller made with `job/make_child` and carved [`Begin::memory`] into
    /// (crate docs, "A job of the process's own"). Its manager can then
    /// stop, debug and dump the process ([`debug`]). None for a process
    /// that is never debugged or dumped.
    pub own_job: Option<Job>,
}

/// The main thread's scheduling context: `budget` microseconds every
/// `period` on `core`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sched {
    pub core: usize,
    pub budget: u64,
    pub period: u64,
}

/// What a session starts the process with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    /// The main thread's priority, at most the caller's thread's maximum
    /// controlled priority (K63).
    pub priority: u8,
    /// Its maximum controlled priority, at most the caller's.
    pub mcp: u8,
    pub sc: Sched,
    /// The process's ID, or None when it has none yet (K67).
    pub id: Option<[u8; ID_LEN]>,
    /// The prefix of the process's request IDs (ADR 0071, rule 1; K91),
    /// which no other process of the node may have. Before the entropy gate
    /// that is `aspis_startup_block::spawn_prefix` of a number the spawner
    /// gives no other process, from 1; after it, 8 random octets. A process
    /// given its ID later may get another prefix with it
    /// ([`Process::write_id`]).
    pub request_prefix: [u8; PREFIX_LEN],
}

/// Where a spawner slot's capability came from: the memory's child, which
/// revoking it removes, or elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Memory,
    Separate,
}

/// The most spawner slots a spawn holds at once, besides the memory's
/// child: the skeleton's five objects, the guarded CNode copy, the badged
/// endpoint, up to 37 memory objects, and the executable's and the own
/// job's copies.
const HELD: usize = 48;
const _: () = assert!(5 + 2 + 2 * MAX_LOADS + 5 + 2 <= HELD);

/// The spawner slots a spawn holds, besides the memory's child.
#[derive(Debug)]
struct Held {
    list: [Option<(CSlot, Origin)>; HELD],
}

impl Held {
    fn new() -> Held {
        Held { list: [None; HELD] }
    }

    fn push(&mut self, s: CSlot, o: Origin) -> bool {
        match self.list.iter_mut().find(|e| e.is_none()) {
            Some(e) => {
                *e = Some((s, o));
                true
            }
            None => false,
        }
    }

    fn remove(&mut self, s: &CSlot) {
        for e in &mut self.list {
            if e.is_some_and(|(h, _)| h == *s) {
                *e = None;
            }
        }
    }
}

/// Deletes the capability in a spawner slot.
fn delete(s: &CSlot) -> Result<(), CNodeError> {
    cnode::Calls::delete(&CNode::from(Slot(s.root)), s.index, s.depth)
}

/// Removes what a spawn made: revokes and deletes the memory's child,
/// which empties every slot of [`Origin::Memory`], and deletes each slot
/// of [`Origin::Separate`]. Gives back each slot it emptied; a slot whose
/// capability is still there isn't reused. Returns the first failure.
fn release(slots: &mut Slots, held: &mut Held, memory: Option<CSlot>) -> Result<(), KernelError> {
    let mut first: Result<(), KernelError> = Ok(());
    let mut revoked = true;
    if let Some(m) = memory {
        let root = CNode::from(Slot(m.root));
        match cnode::Calls::revoke(&root, m.index, m.depth) {
            Ok(_) => match delete(&m) {
                Ok(()) => {
                    slots.free(&m);
                }
                Err(e) => first = Err(e.into()),
            },
            Err(e) => {
                revoked = false;
                first = Err(e.into());
            }
        }
    }
    for e in &mut held.list {
        let Some((s, origin)) = e.take() else {
            continue;
        };
        let gone = match origin {
            Origin::Memory => revoked,
            Origin::Separate => match delete(&s) {
                Ok(()) => true,
                Err(err) => {
                    if first.is_ok() {
                        first = Err(err.into());
                    }
                    false
                }
            },
        };
        if gone {
            slots.free(&s);
        }
    }
    first
}

/// Whether a retype failed for want of memory.
fn no_memory(e: &UntypedError) -> bool {
    matches!(e.kind, ErrorKind::App(untyped::errors::Error::NoMemory(_)))
}

/// Whether a thread call refused its argument.
fn invalid_argument(e: &ThreadError) -> bool {
    matches!(
        e.kind,
        ErrorKind::App(thread::errors::Error::InvalidArgument(_))
    )
}

/// A segment's mapping rights.
fn segment_rights(flags: u32) -> memory::types::MapRights {
    let mut r = 0;
    if flags & PF_R != 0 {
        r |= memory::types::MapRights::READ.0;
    }
    if flags & PF_W != 0 {
        r |= memory::types::MapRights::WRITE.0;
    }
    if flags & PF_X != 0 {
        r |= memory::types::MapRights::EXECUTE.0;
    }
    memory::types::MapRights(r)
}

/// A capability named by its depth-64 address in the spawner's space, as
/// a CNode operation's source: from the root CNode, all 64 bits.
fn by_address(root: u64, address: u64) -> cnode::plain::SlotName {
    cnode::plain::SlotName {
        cnode: root,
        index: address,
        depth: 64,
    }
}

/// The runs of nonzero octets in `b`, as offsets and lengths: what the
/// engine writes zeros over in a clone's tail, and nothing more, so a
/// page that already reads zero keeps sharing the executable's frame
/// (K66).
pub fn nonzero_runs(b: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut at = 0;
    core::iter::from_fn(move || {
        let rest = b.get(at..)?;
        let start = at + rest.iter().position(|&o| o != 0)?;
        let len = b
            .get(start..)
            .map_or(0, |r| r.iter().position(|&o| o == 0).unwrap_or(r.len()));
        at = start + len;
        Some((start, len))
    })
}

/// The objects a segment is loaded with.
#[derive(Clone, Copy, Debug, Default)]
struct SegmentObjects {
    clone: Option<CSlot>,
    zero: Option<CSlot>,
}

/// An open spawn session (crate docs). Dropping it before
/// [`Session::start`] ends undoes everything it did.
#[derive(Debug)]
pub struct Session<'s, 'a, 'b> {
    spawner: &'s mut Spawner<'a>,
    b: Begin,
    plan: Plan,
    /// The start area's layout, from the plan.
    area: StartArea,
    /// Which segments' zero-filled pages a relocation writes into, so
    /// they need a window too.
    zero_windows: [bool; MAX_LOADS],
    /// The window pages the start needs past the executable's, without
    /// the environment's.
    need: u64,
    /// The radix of the process's root CNode.
    table_bits: u8,
    windows: Windows,
    /// The memory's full-size child, everything's source.
    memory: Option<CSlot>,
    held: Held,
    caps: [(&'b [u8], u64); MAX_CAPS],
    ncaps: usize,
    environment: &'b [u8],
    /// The namespace, as the block has it: in the order of the paths'
    /// octets, each with its capability's place in `caps`.
    systype: Option<Systype>,
    prefixes: [namespace::Prefix<'b>; MAX_PREFIXES],
    nprefixes: usize,
    /// The window onto the startup block, kept for the process's life.
    block: Option<Rw>,
}

impl Drop for Session<'_, '_, '_> {
    fn drop(&mut self) {
        self.abort();
    }
}

impl<'b> Session<'_, '_, 'b> {
    /// Begin's checks after the plan: the job, the skeleton's fit, and the
    /// window's room (crate docs, "Begin", 2 and 3).
    fn check(&mut self) -> Result<(), SpawnError> {
        let owns =
            job::Calls::owns(&self.b.job, Slot(self.b.memory.slot)).map_err(at(Step::Check))?;
        if !owns {
            return Err(SpawnError::NotJobMemory);
        }
        if let Some(own) = self.b.own_job {
            self.check_own_job(own)?;
        }
        let plan = self.plan;
        self.fits(false, self.table_bits)?;

        // The start area: the stack PT_GNU_STACK asks for, or the default,
        // and a thread-pointer area for the TLS block (K65).
        let stack = match plan.stack_size() {
            Some(s) => {
                page_up(s).ok_or(SpawnError::BadExecutable(aspis_elf::Error::StackTooLarge))?
            }
            None => DEFAULT_STACK,
        };
        // What the start writes: each clone, each zero-filled part a
        // relocation writes into, the thread-pointer area and the IPC
        // buffer's page, each through a window ([`pages`]).
        let count = pages::count(&plan, self.windows.file(self.b.executable.len))?;
        self.area = StartArea::new(count.tp, stack)
            .ok_or(SpawnError::BadExecutable(aspis_elf::Error::StackTooLarge))?;

        self.zero_windows = count.zero_windows;
        self.need = count.windows(0);
        if self.need > self.windows.room() {
            return Err(SpawnError::WindowTooSmall);
        }
        Ok(())
    }

    /// The process's own job (crate docs, "A job of the process's own"):
    /// the memory must be its, so it is [`Begin::job`] or one below it, and
    /// it must hold no thread and no child job yet. Each listing is one
    /// call from cursor 0, with an empty path and no yields: any entry, or
    /// a next cursor, means the job isn't empty.
    fn check_own_job(&self, own: Job) -> Result<(), SpawnError> {
        let owns = job::Calls::owns(&own, Slot(self.b.memory.slot)).map_err(at(Step::Check))?;
        if !owns {
            return Err(SpawnError::NotJobMemory);
        }
        let t = job::Calls::list_threads(&own, 0, 0, 0, &[]).map_err(at(Step::Check))?;
        if !t.entries.is_empty() || t.next != 0 {
            return Err(SpawnError::OwnJobInUse);
        }
        let c = job::Calls::list_children(&own, 0, 0, &[]).map_err(at(Step::Check))?;
        if !c.entries.is_empty() || c.next != 0 {
            return Err(SpawnError::OwnJobInUse);
        }
        Ok(())
    }

    /// Where the skeleton ends in the memory, with an environment or
    /// without, and a root CNode of this radix.
    fn fits(&self, environment: bool, table_bits: u8) -> Result<u64, SpawnError> {
        let records = Records::of(&self.plan, environment);
        skeleton::watermark(records, table_bits, self.b.memory.bits)
            .ok_or(SpawnError::MemoryTooSmall)
    }

    /// Takes the memory whole (crate docs, "Begin").
    fn take_memory(&mut self) -> Result<(), SpawnError> {
        let bits = self.b.memory.bits;
        let k = self.spawner.slots.alloc().ok_or(SpawnError::NoSlots)?;
        let o = Object::Untyped(bits);
        let r = untyped::Calls::retype(
            &Untyped::from(Slot(self.b.memory.slot)),
            o.kind(),
            o.size_arg(),
            Slot(k.root),
            k.node_index,
            k.node_depth,
            k.offset,
            1,
        );
        match r {
            Ok(()) => {
                self.memory = Some(k);
                Ok(())
            }
            Err(e) => {
                self.spawner.slots.free(&k);
                if no_memory(&e) {
                    Err(SpawnError::MemoryInUse)
                } else {
                    Err(at(Step::Skeleton)(e))
                }
            }
        }
    }

    /// Names initial capabilities: each a name and a capability address in
    /// the spawner's space that names its slot at depth 64 (crate docs,
    /// "Naming capabilities"). Copies are made at [`Session::start`], so a
    /// failed spawn changes no capability given. Over a session a call
    /// carries up to three (ADR 0066, rule 3); the engine takes any number
    /// a call, up to 64 in all. A refusal records none of the call's.
    pub fn add(&mut self, caps: &[(&'b str, u64)]) -> Result<(), SpawnError> {
        let n = self.ncaps + caps.len();
        if n > MAX_CAPS {
            return Err(SpawnError::TooManyCapabilities);
        }
        for (i, (name, _)) in caps.iter().enumerate() {
            let name = name.as_bytes();
            if !is_name(name) {
                return Err(SpawnError::BadName);
            }
            let earlier = caps.get(..i).unwrap_or(&[]).iter().map(|c| c.0.as_bytes());
            let recorded = self
                .caps
                .get(..self.ncaps)
                .unwrap_or(&[])
                .iter()
                .map(|c| c.0);
            if recorded.chain(earlier).any(|o| o == name) {
                return Err(SpawnError::DuplicateName);
            }
        }
        for (dst, (name, address)) in self.caps.iter_mut().skip(self.ncaps).zip(caps) {
            *dst = (name.as_bytes(), *address);
        }
        self.ncaps = n;
        Ok(())
    }

    /// Gives the environment block, opaque octets until D107; empty for
    /// none. A later call replaces it.
    pub fn environment(&mut self, bytes: &'b [u8]) -> Result<(), SpawnError> {
        let len = bytes.len() as u64;
        if len > MAX_ENVIRONMENT {
            return Err(SpawnError::EnvironmentTooLarge);
        }
        if len > 0 {
            self.fits(true, self.table_bits)?;
            if self.need + pages::environment_pages(len) > self.windows.room() {
                return Err(SpawnError::WindowTooSmall);
            }
        }
        self.environment = bytes;
        Ok(())
    }

    /// Gives the process's namespace (ADR 0078, rule 10): the value of
    /// `SYSTYPE` in variant links, if it has one, and up to 8 prefixes, in
    /// any order. Each names a capability that [`Session::add`] was given
    /// before, so a later `add` changes nothing here. No prefix gives no
    /// namespace, whatever `systype` is. A later call replaces it, and a
    /// refusal leaves the one before.
    pub fn namespace(
        &mut self,
        systype: Option<Systype>,
        prefixes: &[Prefix<'b, '_>],
    ) -> Result<(), SpawnError> {
        let mut all = [NO_PREFIX; MAX_PREFIXES];
        let caps = self.caps.get(..self.ncaps).unwrap_or(&[]);
        for (i, p) in prefixes.iter().enumerate() {
            if !namespace::is_prefix(p.path) {
                return Err(SpawnError::BadPrefix);
            }
            let before = prefixes.get(..i).unwrap_or(&[]);
            if before.iter().any(|o| o.path == p.path) {
                return Err(SpawnError::DuplicatePrefix);
            }
            let cap = caps
                .iter()
                .position(|(name, _)| *name == p.cap.as_bytes())
                .and_then(|at| u8::try_from(at).ok())
                .ok_or(SpawnError::NoSuchCapability)?;
            *all.get_mut(i).ok_or(SpawnError::TooManyPrefixes)? = namespace::Prefix {
                path: p.path,
                cap,
                grant: p.grant,
            };
        }
        let n = prefixes.len();
        if let Some(all) = all.get_mut(..n) {
            all.sort_unstable_by_key(|p| p.path);
        }
        (self.systype, self.prefixes, self.nprefixes) = (systype, all, n);
        Ok(())
    }

    /// Gives the process a root CNode of 2^`bits` slots, of which those from
    /// [`slot::FIRST_FREE`] on are free: 8, which is what it gets without
    /// this, to 12 ([`TABLE_BITS`](skeleton::TABLE_BITS)). It takes 32 octets
    /// for each slot from the start of the spawn memory
    /// ([`SpawnError::MemoryTooSmall`]). A refusal changes nothing.
    pub fn set_table_bits(&mut self, bits: u8) -> Result<(), SpawnError> {
        if !TABLE_BITS.contains(&bits) {
            return Err(SpawnError::BadTable);
        }
        self.fits(!self.environment.is_empty(), bits)?;
        self.table_bits = bits;
        Ok(())
    }

    /// Ends the session, undoing what it did, as dropping it does.
    pub fn abort(&mut self) {
        let (area, _) = self.windows.close();
        if let Some(a) = area {
            self.spawner.window = Some(a);
        }
        if let Some(b) = self.block.take()
            && let Ok(a) = b.unmap()
        {
            self.spawner.give_block_page(a);
        }
        // Best-effort: a failure here leaves a slot unused, and nothing
        // reachable.
        let _ = release(&mut self.spawner.slots, &mut self.held, self.memory.take());
    }

    /// The memory's child, as an untyped capability.
    fn memory(&self) -> Result<Untyped, SpawnError> {
        self.memory
            .map(|m| Untyped::from(Slot(m.address)))
            .ok_or(SpawnError::MemoryInUse)
    }

    /// Makes an object into a new spawner slot with `call`, and holds it.
    fn make(
        &mut self,
        step: Step,
        origin: Origin,
        call: impl FnOnce(&CSlot) -> Result<(), KernelError>,
    ) -> Result<CSlot, SpawnError> {
        let s = self.spawner.slots.alloc().ok_or(SpawnError::NoSlots)?;
        if let Err(e) = call(&s) {
            self.spawner.slots.free(&s);
            return Err(SpawnError::Kernel { step, error: e });
        }
        if !self.held.push(s, origin) {
            // Beyond what a spawn makes (HELD): the slot is left held
            // until the memory's child is revoked, and never reused.
            return Err(SpawnError::NoSlots);
        }
        Ok(s)
    }

    /// Retypes one object from the memory's child into a new spawner slot.
    fn retype(&mut self, step: Step, o: Object) -> Result<CSlot, SpawnError> {
        let ut = self.memory()?;
        self.make(step, Origin::Memory, |d| {
            untyped::Calls::retype(
                &ut,
                o.kind(),
                o.size_arg(),
                Slot(d.root),
                d.node_index,
                d.node_depth,
                d.offset,
                1,
            )
            .map_err(KernelError::from)
        })
    }

    /// Makes an anonymous memory object of `pages` pages.
    fn anonymous(&mut self, pages: u64) -> Result<CSlot, SpawnError> {
        let ut = self.memory()?;
        self.make(Step::Skeleton, Origin::Memory, |d| {
            untyped::Calls::make_memory(&ut, pages, d.address).map_err(KernelError::from)
        })
    }

    /// Starts the process (crate docs, "Start"): loading steps 2 to 10.
    /// On an error, everything the session made is gone.
    pub fn start(mut self, st: Start) -> Result<Process, SpawnError> {
        let control = self
            .spawner
            .sched_control
            .get(st.sc.core)
            .copied()
            .ok_or(SpawnError::BadCore)?;
        let plan = self.plan;
        let bits = self.b.memory.bits;
        let env = !self.environment.is_empty();
        let watermark = self.fits(env, self.table_bits)?;
        let exe = self.b.executable;
        let base = PROGRAM_BASE;
        let area = self.area;
        let guard = guard_data(self.table_bits);

        // Step 2: the skeleton, largest first (skeleton::order).
        let cn = self.retype(Step::Skeleton, Object::CNode(self.table_bits))?;
        let as_ = self.retype(Step::Skeleton, Object::AddressSpace)?;
        let th = self.retype(Step::Skeleton, Object::Thread)?;
        let mut segs = [SegmentObjects::default(); MAX_LOADS];
        for (s, o) in plan.segments().iter().zip(segs.iter_mut()) {
            let l = Load::of(s);
            if l.clone > 0 {
                let ut = self.memory()?;
                let offset = (exe.offset + aspis_elf::page_down(s.offset)) / PAGE;
                o.clone = Some(self.make(Step::Skeleton, Origin::Memory, |d| {
                    memory::Calls::clone(&exe.object, ut.slot(), offset, l.clone, d.address)
                        .map_err(KernelError::from)
                })?);
            }
            if l.zero > 0 {
                o.zero = Some(self.anonymous(l.zero)?);
            }
        }
        let stack = self.anonymous(area.stack_size / PAGE)?;
        let tp = self.anonymous(area.tp_pages)?;
        let ipc = self.anonymous(1)?;
        let block = self.anonymous(1)?;
        let env_pages = (self.environment.len() as u64).div_ceil(PAGE);
        let env_obj = if env {
            Some(self.anonymous(env_pages)?)
        } else {
            None
        };
        let sc = self.retype(Step::Skeleton, Object::SchedContext(skeleton::MAIN_SC_BITS))?;
        let ec = self.retype(Step::Skeleton, Object::Eventcount)?;

        // The rest of the memory, as untyped pieces in the child's slots
        // from 80 (K64).
        let mut given = [0u8; MAX_PIECES];
        let mut ngiven = 0;
        if self.b.give_untyped {
            let ut = self.memory()?;
            for ((_, piece), (g, offset)) in
                skeleton::pieces(watermark, bits).zip(given.iter_mut().zip(slot::FIRST_UNTYPED..))
            {
                let o = Object::Untyped(piece);
                untyped::Calls::retype(
                    &ut,
                    o.kind(),
                    o.size_arg(),
                    Slot(cn.root),
                    cn.index,
                    cn.depth,
                    offset,
                    1,
                )
                .map_err(at(Step::Skeleton))?;
                *g = piece;
                ngiven += 1;
            }
        }

        // The main thread's priorities, against the caller's thread (K63),
        // then its spaces: the root CNode through a copy with its guard,
        // so the thread resolves all 64 bits in one level.
        let thread_ = Thread::from(Slot(th.address));
        let caller = self.b.caller_thread.slot();
        thread::Calls::set_mcp(&thread_, caller, st.mcp).map_err(|e| {
            if invalid_argument(&e) {
                SpawnError::McpAboveCaller
            } else {
                at(Step::Skeleton)(e)
            }
        })?;
        thread::Calls::set_priority(&thread_, caller, st.priority).map_err(|e| {
            if invalid_argument(&e) {
                SpawnError::PriorityAboveCaller
            } else {
                at(Step::Skeleton)(e)
            }
        })?;
        let guarded = self.make(Step::Skeleton, Origin::Memory, |d| {
            cnode::Calls::mint(
                &CNode::from(Slot(d.root)),
                d.index,
                d.depth,
                cn.name(),
                rights::NONE,
                guard,
            )
            .map_err(KernelError::from)
        })?;
        let space_ = AddressSpace::from(Slot(as_.address));
        thread::Calls::configure_space(&thread_, Slot(guarded.address), space_.slot())
            .map_err(at(Step::Skeleton))?;

        // Steps 3 and 4: the segments, their tails, their zero-filled
        // pages and their relocations.
        let relro = plan.relro();
        for (i, (s, o)) in plan.segments().iter().zip(segs.iter()).enumerate() {
            let l = Load::of(s);
            let r = segment_rights(s.flags);
            let ro = relro.filter(|x| x.segment == i).map(|x| (x.start, x.end));
            if l.in_place > 0 {
                let offset = (exe.offset + aspis_elf::page_down(s.offset)) / PAGE;
                map_split(
                    exe.object, space_, base, l.start, offset, l.in_place, r, None,
                )
                .map_err(at(Step::Segments))?;
            }
            if let Some(c) = o.clone {
                let c = Memory::from(Slot(c.address));
                map_split(c, space_, base, l.start, 0, l.clone, r, ro)
                    .map_err(at(Step::Segments))?;
                let w = self
                    .windows
                    .take(l.clone)
                    .ok_or(SpawnError::WindowTooSmall)?;
                self.windows
                    .map_rw(w, c, 0, Some(l.start))
                    .map_err(at(Step::Segments))?;
                self.zero_tail(s)?;
            }
            if let Some(z) = o.zero {
                let z = Memory::from(Slot(z.address));
                map_split(z, space_, base, l.zero_start(), 0, l.zero, r, ro)
                    .map_err(at(Step::ZeroPages))?;
                if self.zero_windows.get(i).copied().unwrap_or(false) {
                    let w = self
                        .windows
                        .take(l.zero)
                        .ok_or(SpawnError::WindowTooSmall)?;
                    self.windows
                        .map_rw(w, z, 0, Some(l.zero_start()))
                        .map_err(at(Step::ZeroPages))?;
                }
            }
        }
        {
            let file = self.windows.file(exe.len);
            for r in aspis_elf::relocations(&plan, file) {
                let r = r.map_err(SpawnError::BadExecutable)?;
                if !self.windows.poke(r.offset, &r.value(base).to_le_bytes()) {
                    return Err(SpawnError::BadExecutable(
                        aspis_elf::Error::TargetNotWritable,
                    ));
                }
            }
        }

        // Step 5: the stack, the IPC buffer, the thread-pointer area.
        let rw = map::RW;
        let stack_ = Memory::from(Slot(stack.address));
        memory::Calls::map(
            &stack_,
            space_.slot(),
            area.stack_base,
            0,
            area.stack_size / PAGE,
            rw,
            NO_PAGER_TIMEOUT,
        )
        .map_err(at(Step::StartArea))?;
        let ipc_ = Memory::from(Slot(ipc.address));
        memory::Calls::map(&ipc_, space_.slot(), IPC_BUFFER, 0, 1, rw, NO_PAGER_TIMEOUT)
            .map_err(at(Step::StartArea))?;
        // Touched, so it is resident when registered.
        let w = self.windows.take(1).ok_or(SpawnError::WindowTooSmall)?;
        self.windows
            .map_rw(w, ipc_, 0, None)
            .map_err(at(Step::StartArea))?;
        self.windows.write(w, 0, &[0]);
        thread::Calls::set_ipc_buffer(&thread_, Some(ipc_.slot()), IPC_BUFFER)
            .map_err(at(Step::StartArea))?;
        let tp_ = Memory::from(Slot(tp.address));
        memory::Calls::map(
            &tp_,
            space_.slot(),
            area.tp_base,
            0,
            area.tp_pages,
            rw,
            NO_PAGER_TIMEOUT,
        )
        .map_err(at(Step::StartArea))?;
        let w = self
            .windows
            .take(area.tp_pages)
            .ok_or(SpawnError::WindowTooSmall)?;
        self.windows
            .map_rw(w, tp_, 0, None)
            .map_err(at(Step::StartArea))?;
        // TLS variant 1: word 0 is kept for relibc, word 8 is the IPC
        // buffer's address (K65).
        self.windows.write(w, 0, &0u64.to_le_bytes());
        self.windows
            .write(w, TCB_IPC_BUFFER, &IPC_BUFFER.to_le_bytes());
        if let Some(t) = plan.tls() {
            self.copy_tls(w, &t);
        }

        // Step 6: the library (ADR 0059, rule 3).
        let lib = self.spawner.library;
        if lib.data_pages > 0 {
            memory::Calls::map(
                &lib.object,
                space_.slot(),
                LIBRARY_BASE,
                0,
                lib.data_pages,
                map::R,
                NO_PAGER_TIMEOUT,
            )
            .map_err(at(Step::Library))?;
        }
        memory::Calls::map(
            &lib.object,
            space_.slot(),
            LIBRARY_BASE + lib.data_pages * PAGE,
            lib.data_pages,
            lib.code_pages,
            map::RX,
            NO_PAGER_TIMEOUT,
        )
        .map_err(at(Step::Library))?;

        // Step 7: the environment and the startup block.
        if let Some(e) = env_obj {
            let e = Memory::from(Slot(e.address));
            let w = self
                .windows
                .take(env_pages)
                .ok_or(SpawnError::WindowTooSmall)?;
            self.windows
                .map_rw(w, e, 0, None)
                .map_err(at(Step::Block))?;
            self.windows.write(w, 0, self.environment);
            memory::Calls::map(
                &e,
                space_.slot(),
                ENVIRONMENT_BASE,
                0,
                env_pages,
                map::R,
                NO_PAGER_TIMEOUT,
            )
            .map_err(at(Step::Block))?;
        }
        let badge = self.spawner.next_badge;
        let words = self.write_block(&st, block, &given, ngiven)?;
        let block_ = Memory::from(Slot(block.address));
        memory::Calls::map(
            &block_,
            space_.slot(),
            BLOCK,
            0,
            1,
            map::R,
            NO_PAGER_TIMEOUT,
        )
        .map_err(at(Step::Block))?;

        // Step 8: the capabilities, in the child's slots (crate docs).
        let child = CNode::from(Slot(cn.address));
        let depth = self.table_bits;
        let step8 = at(Step::Capabilities);
        cnode::Calls::mint(
            &child,
            slot::ROOT_CNODE,
            depth,
            cn.name(),
            rights::NONE,
            guard,
        )
        .map_err(step8)?;
        let copy = |to: u64, from: cnode::plain::SlotName, r| {
            cnode::Calls::copy(&child, to, depth, from, r).map_err(at(Step::Capabilities))
        };
        copy(slot::ADDRESS_SPACE, as_.name(), rights::READ_WRITE)?;
        copy(slot::MAIN_THREAD, th.name(), rights::NONE)?;
        copy(slot::MAIN_SC, sc.name(), rights::NONE)?;
        let root = self.spawner.slots.root();
        let fault = self.spawner.fault_endpoint.address();
        let badged = self.make(Step::Capabilities, Origin::Separate, |d| {
            cnode::Calls::mint(
                &CNode::from(Slot(d.root)),
                d.index,
                d.depth,
                by_address(root, fault),
                rights::WRITE_GRANT,
                badge,
            )
            .map_err(KernelError::from)
        })?;
        self.spawner.next_badge += 1;
        copy(slot::FAULT_ENDPOINT, badged.name(), rights::WRITE_GRANT)?;
        copy(slot::ID_EVENTCOUNT, ec.name(), rights::READ)?;
        if let Some(m) = self.b.memory_endpoint {
            copy(
                slot::MEMORY_ENDPOINT,
                by_address(root, m.address()),
                rights::ALL,
            )?;
        }
        if let Some(m) = self.b.manager_session {
            copy(slot::SESSION, by_address(root, m.address()), rights::ALL)?;
        }
        for (k, (_, address)) in (slot::FIRST_CAP..).zip(self.caps.iter().take(self.ncaps)) {
            copy(k, by_address(root, *address), rights::ALL)?;
        }

        // Step 9: the thread.
        let step9 = at(Step::Thread);
        thread::Calls::set_endpoint(
            &thread_,
            thread::types::EndpointRole::FAULT,
            Some(Slot(badged.address)),
        )
        .map_err(step9)?;
        sched_control::Calls::configure(
            &control,
            Slot(sc.address),
            st.sc.budget,
            st.sc.period,
            0,
            0,
            0,
        )
        .map_err(at(Step::Thread))?;
        thread::Calls::bind_context(&thread_, Slot(sc.address)).map_err(at(Step::Thread))?;
        let mut x = [0u64; 31];
        x[0] = BLOCK;
        thread::Calls::write_registers(
            &thread_,
            &thread::plain::Registers {
                x,
                sp: area.stack_top(),
                pc: base + plan.entry(),
                spsr: 0,
                tpidr: 0,
            },
        )
        .map_err(at(Step::Thread))?;

        // Step 10: the copies the spawner keeps for a debugger's manager
        // (ADR 0061, rule 4): the executable's, read-only, a child of the
        // caller's, and the own job's (crate docs, "A job of the process's
        // own").
        let executable = self.make(Step::Resume, Origin::Separate, |d| {
            cnode::Calls::copy(
                &CNode::from(Slot(d.root)),
                d.index,
                d.depth,
                by_address(root, exe.object.address()),
                rights::READ,
            )
            .map_err(KernelError::from)
        })?;
        let own_job = match self.b.own_job {
            Some(j) => Some(self.make(Step::Resume, Origin::Separate, |d| {
                cnode::Calls::copy(
                    &CNode::from(Slot(d.root)),
                    d.index,
                    d.depth,
                    by_address(root, j.address()),
                    // Read and write, all `debug` needs: wider authority
                    // over the job stays with the caller's own capability
                    // (ADR 0058, rule 9).
                    rights::READ_WRITE,
                )
                .map_err(KernelError::from)
            })?),
            None => None,
        };
        // Then give up the spawner's copies but the thread's, the
        // scheduling context's (K64), the eventcount's, the address
        // space's and those two, unmap the session's windows, and resume.
        let kept = |s: CSlot| {
            s == th || s == sc || s == ec || s == as_ || s == executable || Some(s) == own_job
        };
        for e in &mut self.held.list {
            let Some((s, _)) = *e else { continue };
            if kept(s) {
                continue;
            }
            delete(&s).map_err(at(Step::Resume))?;
            *e = None;
            self.spawner.slots.free(&s);
        }
        let (window, unmapped) = self.windows.close();
        if let Some(a) = window {
            self.spawner.window = Some(a);
        }
        unmapped.map_err(at(Step::Resume))?;
        thread::Calls::resume(&thread_).map_err(at(Step::Resume))?;

        // The process is running: the session gives up what it holds to
        // the process, so dropping it undoes nothing.
        for s in [th, sc, ec, as_, executable].into_iter().chain(own_job) {
            self.held.remove(&s);
        }
        let memory = self.memory.take().ok_or(SpawnError::MemoryInUse)?;
        let block = self.block.take().ok_or(SpawnError::WindowTooSmall)?;
        Ok(Process {
            memory,
            thread: th,
            sched_context: sc,
            eventcount: ec,
            address_space: as_,
            executable,
            executable_offset: exe.offset,
            code: code_segments(&plan, &exe, base),
            library: Range {
                start: LIBRARY_BASE + lib.data_pages * PAGE,
                end: LIBRARY_BASE + (lib.data_pages + lib.code_pages) * PAGE,
            },
            own_job,
            attached: false,
            block,
            words,
            id_present: st.id.is_some(),
            badge,
            base,
            entry: base + plan.entry(),
        })
    }

    /// Zeroes a clone's last page past the segment's file data, through
    /// its window, only where it doesn't read zero (K66): a page that
    /// reads zero already keeps sharing the executable's frame.
    fn zero_tail(&self, s: &aspis_elf::Segment) -> Result<(), SpawnError> {
        let file_end = s.vaddr + s.filesz;
        let in_page = file_end % PAGE;
        if in_page == 0 {
            return Ok(());
        }
        let mut page = [0u8; PAGE as usize];
        let tail = page.get_mut(..(PAGE - in_page) as usize).unwrap_or(&mut []);
        if !self.windows.peek(file_end, tail) {
            return Err(SpawnError::WindowTooSmall);
        }
        for (start, len) in nonzero_runs(tail) {
            if !self.windows.zero(file_end + start as u64, len as u64) {
                return Err(SpawnError::WindowTooSmall);
            }
        }
        Ok(())
    }

    /// Copies the `PT_TLS` template into the thread-pointer area's window
    /// `w`, from the relocated image: a writable segment's octets from its
    /// window, a read-only one's from the file, and zeros past the file
    /// data (K65). The rest of its memory size reads zero already: the
    /// area is fresh.
    fn copy_tls(&self, w: usize, t: &aspis_elf::Tls) {
        let file = self.windows.file(self.b.executable.len);
        let mut chunk = [0u8; 256];
        let mut done = 0u64;
        while done < t.filesz {
            let n = (t.filesz - done).min(chunk.len() as u64);
            let out = chunk.get_mut(..n as usize).unwrap_or(&mut []);
            for (j, o) in out.iter_mut().enumerate() {
                let a = t.vaddr + done + j as u64;
                *o = self
                    .windows
                    .peek_octet(a)
                    .unwrap_or_else(|| file_octet(&self.plan, file, a));
            }
            self.windows.write(w, t.offset() + done, out);
            done += n;
        }
    }

    /// Writes the startup block (K65) through a block page's window, which
    /// the session keeps. Returns where the ID record and the request-ID
    /// prefix lie.
    fn write_block(
        &mut self,
        st: &Start,
        block: CSlot,
        given: &[u8; MAX_PIECES],
        ngiven: usize,
    ) -> Result<IdPlaces, SpawnError> {
        let plan = self.plan;
        let area = self.area;
        let lib = self.spawner.library;
        let mut buf = [0u8; aspis_startup_block::PAGE];
        let mut w = Writer::new(&mut buf);
        let werr = |e: aspis_startup_block::Error| match e {
            aspis_startup_block::Error::TooLarge => SpawnError::BlockTooLarge,
            e => SpawnError::Block(e),
        };
        w.library(aspis_startup_block::Library {
            base: LIBRARY_BASE,
            size: (lib.data_pages + lib.code_pages) * PAGE,
        })
        .map_err(werr)?;
        if self.ncaps > 0 {
            w.caps(
                (slot::FIRST_CAP..)
                    .zip(self.caps.iter().take(self.ncaps))
                    .map(|(address, (name, _))| Cap { address, name }),
            )
            .map_err(werr)?;
        }
        if self.b.memory_endpoint.is_some() {
            w.memory_endpoint(slot::MEMORY_ENDPOINT).map_err(werr)?;
        }
        w.self_record(&SelfRecord {
            root_cnode: slot::ROOT_CNODE,
            radix: self.table_bits,
            guard_size: guard_size(self.table_bits),
            guard: 0,
            address_space: slot::ADDRESS_SPACE,
            main_thread: slot::MAIN_THREAD,
            main_sc: slot::MAIN_SC,
            fault_endpoint: slot::FAULT_ENDPOINT,
            manager_session: self.b.manager_session.map_or(0, |_| slot::SESSION),
            first_free: slot::FIRST_FREE,
        })
        .map_err(werr)?;
        if ngiven > 0 {
            let pieces = given.get(..ngiven).unwrap_or(&[]);
            w.untyped(
                slot::FIRST_UNTYPED,
                pieces.iter().map(|&bits| aspis_startup_block::Piece {
                    bits,
                    device: false,
                }),
            )
            .map_err(werr)?;
        }
        if !self.environment.is_empty() {
            w.environment(Environment {
                address: ENVIRONMENT_BASE,
                length: self.environment.len() as u64,
            })
            .map_err(werr)?;
        }
        let id = match st.id {
            Some(id) => Id::present(id, slot::ID_EVENTCOUNT),
            None => Id::absent(slot::ID_EVENTCOUNT),
        };
        let id_offset = w.id(&id).map_err(werr)?;
        let tls = plan.tls();
        w.main_thread(&MainThread {
            stack_base: area.stack_base,
            stack_size: area.stack_size,
            guard_size: STACK_GUARD,
            ipc_buffer: IPC_BUFFER,
            thread_pointer: area.tp_base,
            tls_template: tls.map_or(0, |t| PROGRAM_BASE + t.vaddr),
            tls_filesz: tls.map_or(0, |t| t.filesz),
            tls_memsz: tls.map_or(0, |t| t.memsz),
            tls_align: tls.map_or(0, |t| t.align.max(1)),
        })
        .map_err(werr)?;
        let phdrs = plan.phdrs();
        w.image(&Image {
            base: PROGRAM_BASE,
            phdrs: phdrs.map_or(0, |p| PROGRAM_BASE + p.vaddr),
            phentsize: phdrs.map_or(0, |_| u64::from(plan.phentsize())),
            phnum: phdrs.map_or(0, |_| u64::from(plan.phnum())),
        })
        .map_err(werr)?;
        let prefix = w.request_prefix(st.request_prefix).map_err(werr)?;
        w.cpu_features(self.spawner.cpu_features).map_err(werr)?;
        if self.nprefixes > 0 {
            let prefixes = self.prefixes.iter().take(self.nprefixes).copied();
            w.namespace(self.systype, prefixes).map_err(werr)?;
        }
        let written = w.finish().map_err(werr)?;

        let page = self
            .spawner
            .block_page()
            .ok_or(SpawnError::WindowTooSmall)?;
        let rw = match Rw::map_in(page, Memory::from(Slot(block.address)), 0) {
            Ok(rw) => rw,
            Err((page, e)) => {
                self.spawner.give_block_page(page);
                return Err(at(Step::Block)(e));
            }
        };
        rw.write(0, buf.get(..written.len).unwrap_or(&[]));
        self.block = Some(rw);
        Ok(IdPlaces {
            id: id_offset as u64,
            prefix: prefix as u64,
        })
    }
}

/// Where a process's ID record's payload and its request-ID prefix lie in
/// its startup block, both 8-aligned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdPlaces {
    pub id: u64,
    pub prefix: u64,
}

/// The stores [`store_id`] makes: a window's, or a test's recorder's.
pub trait IdStores {
    /// Writes `octets` at `offset`, in no order with other plain writes.
    fn write(&mut self, offset: u64, octets: &[u8]);
    /// Stores the little-endian `word` at `offset`, a multiple of 8, as one
    /// single-copy-atomic store-release.
    fn store_release(&mut self, offset: u64, word: u64);
}

impl IdStores for &Rw {
    fn write(&mut self, offset: u64, octets: &[u8]) {
        Rw::write(self, offset, octets);
    }

    fn store_release(&mut self, offset: u64, word: u64) {
        self.store_word_release(offset, word);
    }
}

/// [`Process::write_id`]'s stores into the block, in K67's order: the ID's
/// octets; the prefix, as one 64-bit word; and last the present word, a
/// store-release, so a reader that sees it sees the other two.
pub fn store_id(
    to: &mut impl IdStores,
    at: IdPlaces,
    id: &[u8; ID_LEN],
    prefix: Option<[u8; PREFIX_LEN]>,
) {
    to.write(at.id + ID_OCTETS as u64, id);
    if let Some(p) = prefix {
        to.store_release(at.prefix, u64::from_le_bytes(p));
    }
    to.store_release(at.id + ID_PRESENT as u64, 1);
}

/// The file's octet at link address `a`, from the segment whose file data
/// holds it, or 0 past every segment's file data.
fn file_octet(plan: &Plan, file: &[u8], a: u64) -> u8 {
    plan.segments()
        .iter()
        .find(|s| a >= s.vaddr && a - s.vaddr < s.filesz)
        .and_then(|s| usize::try_from(s.offset + (a - s.vaddr)).ok())
        .and_then(|o| file.get(o).copied())
        .unwrap_or(0)
}

/// Maps `pages` pages of `obj` from page `offset` at link address `link`
/// plus `base` in `space`, with `rights`, but the pages of `relro`
/// (link addresses, page-aligned) read-only (K79).
#[allow(clippy::too_many_arguments)]
fn map_split(
    obj: Memory,
    space: AddressSpace,
    base: u64,
    link: u64,
    offset: u64,
    pages: u64,
    rights: memory::types::MapRights,
    relro: Option<(u64, u64)>,
) -> Result<(), MemoryError> {
    let end = link + pages * PAGE;
    let (rs, re) = relro.map_or((end, end), |(s, e)| {
        (s.clamp(link, end), e.clamp(link, end))
    });
    for (a, b, r) in [
        (link, rs, rights),
        (rs, re, map::R),
        (re.max(rs), end, rights),
    ] {
        if b > a {
            memory::Calls::map(
                &obj,
                space.slot(),
                base + a,
                offset + (a - link) / PAGE,
                (b - a) / PAGE,
                r,
                NO_PAGER_TIMEOUT,
            )?;
        }
    }
    Ok(())
}

/// One executable `PT_LOAD` of a process, as spawn mapped it: what a
/// debugger's private clone replaces (ADR 0061, rule 4; kernel
/// specification K71).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeSegment {
    /// Its first page's address in the process.
    pub address: u64,
    /// Its first page's offset in the executable's object, in pages.
    pub offset: u64,
    /// Its pages.
    pub pages: u64,
    /// Whether it is mapped in place from the executable's object, as one
    /// mapping: every segment an ASPIS link makes. A cloned one, with a
    /// zero-filled tail, is an anonymous clone a debugger can't replace
    /// ([`debug::DebugError::AnonymousCode`]).
    pub in_place: bool,
}

/// The executable segments of `plan`, loaded at `base` from `exe`, in
/// segment order.
fn code_segments(plan: &Plan, exe: &Executable, base: u64) -> [Option<CodeSegment>; MAX_LOADS] {
    let mut code = [None; MAX_LOADS];
    let segments = plan.segments().iter().filter(|s| s.flags & PF_X != 0);
    for (c, s) in code.iter_mut().zip(segments) {
        let l = Load::of(s);
        *c = Some(CodeSegment {
            address: base + l.start,
            offset: (exe.offset + aspis_elf::page_down(s.offset)) / PAGE,
            pages: l.in_place + l.clone + l.zero,
            in_place: !l.cloned(),
        });
    }
    code
}

/// A spawned process, as its spawner holds it: what it needs to write its
/// ID (K67), read its main thread's registers after a fault, tear it down
/// (K81), and, as a debugger's manager, stop, attach to and detach from it
/// ([`debug`]; ADR 0061, rule 4).
#[derive(Debug)]
pub struct Process {
    /// The memory's full-size child, everything's source.
    memory: CSlot,
    /// The main thread, with every right: the spawner's own copy.
    thread: CSlot,
    /// The main scheduling context, with every right: the spawner's own
    /// (K64).
    sched_context: CSlot,
    /// The ID eventcount, with every right.
    eventcount: CSlot,
    /// The address space, with every right: the spawner's own.
    address_space: CSlot,
    /// The executable's object, read only: a copy of [`Begin::executable`]'s,
    /// its child, which a private clone is made from (kernel specification
    /// K71, K78).
    executable: CSlot,
    /// The executable's offset in its object, in octets.
    executable_offset: u64,
    /// Its executable segments, in segment order.
    code: [Option<CodeSegment>; MAX_LOADS],
    /// The kernel interface library's code range in the process, which no
    /// private clone replaces (ADR 0059, rule 3; ADR 0061, rule 4).
    library: Range<u64>,
    /// A copy of [`Begin::own_job`], when the process has a job of its own.
    own_job: Option<CSlot>,
    /// Whether a debug session is attached ([`debug::attach`]).
    attached: bool,
    /// The spawner's window onto the startup block.
    block: Rw,
    /// Where the ID record's payload and the request-ID prefix lie in the
    /// block.
    words: IdPlaces,
    id_present: bool,
    badge: u64,
    base: u64,
    entry: u64,
}

impl Process {
    /// The main thread, with every right: the spawner's, for
    /// `thread/read_registers` after a fault and for teardown. Never give
    /// it out: a caller gets [`Process::give_main_thread`]'s copy (K63).
    pub fn thread(&self) -> Thread {
        Thread::from(Slot(self.thread.address))
    }

    /// The main scheduling context, with every right: the spawner's own
    /// (K64), to read its `consumed` time, reconfigure it through
    /// scheduling control, or unbind it. The process has a copy in its
    /// slot 4.
    pub fn sched_context(&self) -> SchedContext {
        SchedContext::from(Slot(self.sched_context.address))
    }

    /// Copies the main thread's capability, with no rights, into the empty
    /// spawner slot `dest`: what spawn returns to its caller (K63).
    pub fn give_main_thread(&self, dest: &CSlot) -> Result<(), CNodeError> {
        cnode::Calls::copy(
            &CNode::from(Slot(dest.root)),
            dest.index,
            dest.depth,
            self.thread.name(),
            rights::NONE,
        )
    }

    /// The address space, with every right: the spawner's own, for a
    /// debugger's manager (ADR 0061, rule 4; [`debug`]). Never give it
    /// out: a debugger gets [`debug::debug_copies`]' copy, with the
    /// rights its session allows.
    pub fn address_space(&self) -> AddressSpace {
        AddressSpace::from(Slot(self.address_space.address))
    }

    /// The executable's object, read only: the spawner's copy, a child of
    /// the caller's [`Begin::executable`] capability, which a debugger's
    /// private clone is made from ([`debug::attach`]). It derives from the
    /// caller's capability, so the caller must not revoke that while the
    /// process lives (crate docs, "What the engine trusts its caller
    /// with").
    pub fn executable(&self) -> Memory {
        Memory::from(Slot(self.executable.address))
    }

    /// The executable's offset in its object, in octets.
    pub fn executable_offset(&self) -> u64 {
        self.executable_offset
    }

    /// Its executable segments, as spawn mapped them, in segment order.
    pub fn code(&self) -> impl Iterator<Item = &CodeSegment> {
        self.code.iter().flatten()
    }

    /// Its job of its own ([`Begin::own_job`]): the spawner's copy, with
    /// the read and write rights, or fewer if the caller gave fewer. None for a process spawned without one,
    /// which [`debug`] refuses.
    pub fn own_job(&self) -> Option<Job> {
        self.own_job.map(|j| Job::from(Slot(j.address)))
    }

    /// The badge its faults arrive with on the spawner's fault endpoint.
    pub fn badge(&self) -> u64 {
        self.badge
    }

    /// Where its image was loaded.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Its entry point.
    pub fn entry(&self) -> u64 {
        self.entry
    }

    /// The spawner's window onto its startup block. It lies in the
    /// caller's memory: mapped only while the caller hasn't revoked that
    /// memory (crate docs, "What the engine trusts its caller
    /// with"; K83).
    pub fn block(&self) -> &Rw {
        &self.block
    }

    /// Gives the process its ID (K67): writes the ID's octets, then the
    /// request-ID prefix, if there is a new one, then the present word as
    /// a store-release, through the spawner's window onto the block, then a
    /// barrier and the ID eventcount's advance. The runtime's reader reads
    /// the present word, then an acquire barrier, then the octets
    /// (`aspis_rt::id`). The record changes once.
    ///
    /// The prefix is one 64-bit store ([`store_id`]), so a thread that reads it
    /// meanwhile gets the old one or the new one, never a mix, and both are
    /// this process's own; one that has seen the ID gets the new one.
    ///
    /// The block lies in the caller's memory. If the caller has revoked
    /// that memory, the window is unmapped and the write faults in the
    /// spawner's thread: the caller must not (crate docs, "What the
    /// engine trusts its caller with"; K83).
    pub fn write_id(
        &mut self,
        id: [u8; ID_LEN],
        prefix: Option<[u8; PREFIX_LEN]>,
    ) -> Result<(), IdError> {
        if self.id_present {
            return Err(IdError::Present);
        }
        store_id(&mut &self.block, self.words, &id, prefix);
        // DMB ISH: the present word before the advance's wake (K67).
        fence(Ordering::SeqCst);
        self.id_present = true;
        eventcount::Calls::advance(&Eventcount::from(Slot(self.eventcount.address)))
            .map(|_| ())
            .map_err(IdError::Advance)
    }
}
