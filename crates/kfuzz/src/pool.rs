// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The capability space the random calls work in, and what is in it when a
//! program starts.
//!
//! **The layout.** Each executor's root CNode has two entries: the *pool*
//! CNode and the *handles* CNode. The pool holds everything a program works
//! on. The handles CNode holds one capability, to the pool CNode, for the
//! CNode calls to aim at.
//!
//! | Address, 64 bits | Names |
//! |---|---|
//! | `i`, below [`SLOTS`] | Slot `i` of the pool |
//! | [`POOL_CNODE`] | The pool CNode's own capability |
//!
//! No capability names the root or the handles CNode, so no CNode call can
//! delete, move or overwrite an entry in either, whatever its arguments.
//! `tests/sandbox.rs` checks that with the kernel's own lookup.
//!
//! **The slots.** Slot 0 stays empty, since address 0 means "none". The
//! seeded objects ([`Seed`]) come next. Then each record has
//! [`PER_RECORD`] slots of its own, by the record's number, for what it
//! makes: so "what record 7 made" is a fixed place, whether or not record 7
//! is still in the program, and whether or not its call succeeded. Last come
//! [`WINDOWS`] runs of slots for the calls that fill a run.
//!
//! A pool slot's address is its index in the pool CNode too, at depth
//! [`RADIX`]. So one operand serves as either.

use crate::table::kind::*;

/// The pool CNode's radix.
pub const RADIX: u32 = 10;
/// The pool's slots.
pub const SLOTS: u64 = 1 << RADIX;

/// The root CNode's radix: the pool at index 0, the handles at index 1.
pub const ROOT_RADIX: u32 = 1;
/// The root CNode's guard, of zeros, which leaves [`RADIX`] bits for the
/// CNodes under it.
pub const ROOT_GUARD_SIZE: u32 = 64 - ROOT_RADIX - RADIX;
/// The pool's entry in the root CNode.
pub const ROOT_POOL: u64 = 0;
/// The handles CNode's entry in the root CNode.
pub const ROOT_HANDLES: u64 = 1;
/// The handles CNode's radix.
pub const HANDLES_RADIX: u32 = 1;
/// The handles CNode's guard, of zeros.
pub const HANDLES_GUARD_SIZE: u32 = RADIX - HANDLES_RADIX;
/// The pool CNode's capability in the handles CNode.
pub const HANDLE_POOL: u64 = 0;
/// The address of the pool CNode's capability.
pub const POOL_CNODE: u64 = ROOT_HANDLES << RADIX | HANDLE_POOL;

/// The slots of one record.
pub const PER_RECORD: u64 = 8;
/// The first record's first slot.
pub const FIRST_MADE: u64 = 256;
/// The runs for calls that fill a run of slots.
pub const WINDOWS: u64 = 16;
/// The slots of one run: `job/list_threads` fills 16.
pub const PER_WINDOW: u64 = 16;
/// The first run's first slot.
pub const FIRST_WINDOW: u64 = FIRST_MADE + crate::program::MAX_RECORDS as u64 * PER_RECORD;

const _: () = assert!((Seed::ALL.len() as u64) < FIRST_MADE);
const _: () = assert!(FIRST_WINDOW + WINDOWS * PER_WINDOW <= SLOTS);

/// Slot `k` of record `id`.
pub const fn made(id: u8, k: u64) -> u64 {
    FIRST_MADE + (id as u64 % crate::program::MAX_RECORDS as u64) * PER_RECORD + k % PER_RECORD
}

/// Slot `k` of run `w`.
pub const fn window(w: u8, k: u64) -> u64 {
    FIRST_WINDOW + (w as u64 % WINDOWS) * PER_WINDOW + k % PER_WINDOW
}

/// The rights bits, as `aspis.kernel.cnode`'s `rights` numbers them.
const READ: u8 = 1;
const WRITE: u8 = 2;
const GRANT_REPLY: u8 = 8;
const ALL: u8 = 15;

macro_rules! seeds {
    ($($(#[$doc:meta])* $v:ident, $name:literal, $kind:expr, $rights:expr;)*) => {
        /// An object the pool holds when a program starts. Random calls
        /// would rarely build these, so the supervisor does. One that a run
        /// has no use for, such as a third victim's thread, is left out: its
        /// slot is empty, which is a case worth having.
        ///
        /// A program's octets hold a seed's place here, so a new one goes
        /// last: a committed program then keeps its meaning.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum Seed { $($(#[$doc])* $v,)* }

        impl Seed {
            /// Every seed, in slot order.
            pub const ALL: &'static [Seed] = &[$(Seed::$v,)*];

            /// Its name in a dump.
            pub const fn name(self) -> &'static str {
                match self { $(Seed::$v => $name,)* }
            }

            /// Its capability's kind.
            pub const fn kind(self) -> u16 {
                match self { $(Seed::$v => $kind,)* }
            }

            /// Its capability's rights. A kind that carries none has all,
            /// so that a search by rights finds it.
            pub const fn rights(self) -> u8 {
                match self { $(Seed::$v => $rights,)* }
            }
        }
    };
}

seeds! {
    /// An endpoint, with no badge.
    Endpoint, "endpoint", ENDPOINT, ALL;
    /// An endpoint with a badge and all four rights, which
    /// `cancel_badged_sends` needs.
    EndpointBadged, "endpoint-badged", ENDPOINT, ALL;
    /// The first endpoint again, with the read right only.
    EndpointRead, "endpoint-read", ENDPOINT, READ;
    /// An endpoint that a passive victim serves.
    EndpointServed, "endpoint-served", ENDPOINT, WRITE | GRANT_REPLY;
    /// A badged endpoint the supervisor serves, for
    /// `job/set_memory_endpoint`.
    EndpointMemory, "endpoint-memory", ENDPOINT, WRITE | GRANT_REPLY;
    /// A badged endpoint the supervisor serves, for `thread/set_endpoint`.
    EndpointFault, "endpoint-fault", ENDPOINT, WRITE | GRANT_REPLY;
    Reply, "reply", REPLY, ALL;
    /// The victims' reply object, which a serving victim receives with: an
    /// executor's reply through it answers the victim's caller.
    ReplyOther, "reply-other", REPLY, ALL;
    WaitSet, "wait-set", WAIT_SET, ALL;
    Eventcount, "eventcount", EVENTCOUNT, ALL;
    /// An eventcount that victims wait on.
    EventcountWaited, "eventcount-waited", EVENTCOUNT, ALL;
    /// The first eventcount again, with the read right only.
    EventcountRead, "eventcount-read", EVENTCOUNT, READ;
    /// The victims' threads.
    Victim0, "victim-0", THREAD, ALL;
    Victim1, "victim-1", THREAD, ALL;
    Victim2, "victim-2", THREAD, ALL;
    /// The first victim again, with the read right only.
    VictimRead, "victim-read", THREAD, READ;
    /// A thread with no context, which never ran.
    ThreadSpare, "thread-spare", THREAD, ALL;
    /// The victims' address space.
    VictimSpace, "victim-space", ADDRESS_SPACE, ALL;
    /// An address space with nothing mapped.
    SpaceSpare, "space-spare", ADDRESS_SPACE, ALL;
    /// The victims' scheduling contexts, bound to them.
    Context0, "context-0", SCHED_CONTEXT, ALL;
    Context1, "context-1", SCHED_CONTEXT, ALL;
    Context2, "context-2", SCHED_CONTEXT, ALL;
    /// A configured context, bound to nothing.
    ContextSpare, "context-spare", SCHED_CONTEXT, ALL;
    /// A context nobody has configured.
    ContextBlank, "context-blank", SCHED_CONTEXT, ALL;
    /// Scheduling control of the cores from 1. Core 0's isn't here
    /// ([`crate::sandbox`]).
    Control1, "control-1", SCHED_CONTROL, ALL;
    Control2, "control-2", SCHED_CONTROL, ALL;
    Control3, "control-3", SCHED_CONTROL, ALL;
    /// A CNode of [`CNODE_RADIX`] with no guard and a few capabilities in
    /// it, for `cnode/copy_table` to copy.
    CnodeFull, "cnode-full", CNODE, ALL;
    /// A CNode of the same shape with nothing in it.
    CnodeEmpty, "cnode-empty", CNODE, ALL;
    /// Untyped memory, from the arena.
    Untyped, "untyped", UNTYPED, ALL;
    UntypedOther, "untyped-other", UNTYPED, ALL;
    /// One page of untyped memory, which runs out at once.
    UntypedPage, "untyped-page", UNTYPED, ALL;
    /// An anonymous memory object, none of whose pages is resident.
    Memory, "memory", MEMORY, ALL;
    /// An anonymous memory object mapped in the victims' space, whose pages
    /// a victim has touched.
    MemoryTouched, "memory-touched", MEMORY, ALL;
    /// The first memory object again, with the read right only.
    MemoryRead, "memory-read", MEMORY, READ;
    /// The pager object's memory, mapped in the victims' space.
    MemoryPaged, "memory-paged", MEMORY, READ | WRITE;
    /// A pager object, whose endpoint the supervisor serves.
    Pager, "pager", PAGER_OBJECT, ALL;
    /// The arena's job.
    Job, "job", JOB, ALL;
    /// Its child, two levels below the root job.
    JobChild, "job-child", JOB, ALL;
    /// The victims' job.
    JobVictims, "job-victims", JOB, ALL;
    /// The arena's job again, with the read right only.
    JobRead, "job-read", JOB, READ;
    /// The arena's job's memory.
    JobMemory, "job-memory", JOB_MEMORY, ALL;
    /// The handler of the interrupt the supervisor raises.
    InterruptSpi, "interrupt-spi", INTERRUPT_HANDLER, ALL;
    /// The handler of the message-signaled interrupt the supervisor raises.
    InterruptMsi, "interrupt-msi", INTERRUPT_HANDLER, ALL;
    /// The log ring, with a badge, so that the executors' records are told
    /// from the kernel's.
    LogRing, "log-ring", LOG_RING, READ | WRITE;
    /// The log ring with the read right only, and no badge, so that a mint
    /// can set one.
    LogRingRead, "log-ring-read", LOG_RING, READ;
    /// A device no hardware is behind, for its mappings: device control,
    /// which has the same interface, stays the supervisor's.
    Device, "device", DEVICE, ALL;
}

/// The radix of [`Seed::CnodeFull`] and [`Seed::CnodeEmpty`].
pub const CNODE_RADIX: u32 = 4;

impl Seed {
    /// The seed numbered `n` modulo how many there are.
    pub const fn wrap(n: u8) -> Seed {
        Seed::ALL[n as usize % Seed::ALL.len()]
    }

    /// Its pool slot.
    pub const fn slot(self) -> u64 {
        self as u64 + 1
    }

    /// Whether the rest of the program needs it: the memory, jobs and
    /// CNodes that most of the pool hangs from. A generated program
    /// destroys or moves these only late.
    pub const fn is_precious(self) -> bool {
        matches!(
            self,
            Seed::Untyped
                | Seed::UntypedOther
                | Seed::Job
                | Seed::JobVictims
                | Seed::VictimSpace
                | Seed::Victim0
                | Seed::Victim1
                | Seed::Victim2
        )
    }
}

/// A stretch of some address space that programs aim at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Window {
    /// The victims' data, mapped from [`Seed::MemoryTouched`].
    Data,
    /// The victims' code.
    Code,
    /// The victims' mapping of [`Seed::MemoryPaged`].
    Paged,
    /// A stretch of the victims' space with nothing mapped.
    Hole,
    /// The executors' scratch pages, the first executor's, which every
    /// executor shares and none needs (`crate::area::window`).
    Own,
}

impl Window {
    pub const ALL: [Window; 5] = [
        Window::Data,
        Window::Code,
        Window::Paged,
        Window::Hole,
        Window::Own,
    ];

    /// The window numbered `n` modulo how many there are.
    pub const fn wrap(n: u8) -> Window {
        Window::ALL[n as usize % Window::ALL.len()]
    }

    pub const fn name(self) -> &'static str {
        match self {
            Window::Data => "data",
            Window::Code => "code",
            Window::Paged => "paged",
            Window::Hole => "hole",
            Window::Own => "own",
        }
    }
}

/// The pages of each [`Window`].
pub const WINDOW_PAGES: u64 = 16;
/// The octets of each [`Window`].
pub const WINDOW_BYTES: u64 = WINDOW_PAGES * 4096;

/// The I/O address at which the supervisor maps a page for the pool's device,
/// one of those a program's calls name.
pub const DEVICE_IO: u64 = 1 << 30;
