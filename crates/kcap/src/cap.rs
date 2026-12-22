// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The capability kinds and their encoding in two words, bit-packed as seL4
//! packs its `cap_t` (kernel specification, "Capability spaces and lookup").
//!
//! Word 0 bits 0 to 4 hold a tag, and a tag of 0 is the null capability, so
//! an empty slot is all zero. The tags are the kernel's own, and C17a's
//! private ABI reports them as its kind codes ([`Kind::code`]): identify
//! returns one, and retype takes one. They never reach an interface: the
//! kernel interface library maps them to the public kinds, which are ADR
//! 0070's interface numbers (ADR 0059, rule 2; kernel specification K75).
//!
//! | Kind | Word 0 | Word 1 |
//! |---|---|---|
//! | Untyped | tag, device (5), size bits (6-11), base (12-47, in place), piece (48-50) | watermark; for a piece of at most 2^26 bytes, the watermark (0-26) and its job's pointer >> 11 (27-63) |
//! | CNode | tag, radix (5-10), guard size (11-16), pointer >> 6 (17-58) | guard |
//! | Frame | tag, device (5), size code (6-7), rights (8-11), base >> 12 (16-51) | 0; or bit 3 alone, a thread's IPC buffer (C14) |
//! | Address space | tag, rights (5-8), base (13-47, in place) | 0 |
//! | Endpoint | tag, rights (5-8), pointer >> 6 (9-50), binding (51-53) | badge, 0 if unbadged |
//! | Zombie | tag, zombie kind (5-7 and 56), radix or size bits (8-13), pointer >> 6 (14-55) | slots still to clear; for an endpoint or an eventcount, 1 while waiters are left |
//! | Thread | tag, rights (5-8), pointer >> 11 (9-45) | 0 |
//! | Scheduling context | tag, size bits (5-8), binding (9-10), pointer >> 8 (11-50) | 0 |
//! | Scheduling control | tag, core (5-12) | 0 |
//! | Reply object | tag, rights (5-8), pointer >> 7 (9-49) | 0 |
//! | Eventcount | tag, rights (5-8), pointer >> 6 (9-50), binding (51-53), wait set's size bits (54-57) | 0 |
//! | Wait set | tag, rights (5-8), size bits (9-12), pointer >> 7 (13-53) | 0 |
//! | Memory object | tag, rights (5-8), binding (9-12), pointer >> 9 (13-51) | an IPC buffer's page, in pages; otherwise 0 |
//! | Pager | tag, rights (5-8), pointer >> 9 (13-51) | 0 |
//! | Device memory | tag, rights (5-8), non-cacheable (9), size bits (10-15), base >> 12 (16-51), binding (52-55) | a page count, reserved: always 0 from C15 |
//! | Job | tag, rights (5-8), pointer >> 11 (9-45) | 0 |
//! | Job memory | tag, pointer >> 11 (9-45) | 0 |
//! | Interrupt control | tag | 0 |
//! | Interrupt handler | tag, entry pointer >> 7 (5-45) | 0 |
//! | ITS table | tag, role (5-6), size bits (7-12), pointer >> 12 (13-48) | 0 |
//! | ITS device | tag, size bits (5-8), pointer >> 9 (9-47) | 0 |
//! | Log ring | tag, rights (5-8) | badge (0-43), 0 if unbadged |
//! | Device control | tag | the first requester ID (0-31) and the last (32-63) |
//! | Device | tag, size bits (5-10), pointer (13-47, in place) | 0 |
//! | SMMU table | tag, role (5-6), size bits (7-12), pointer >> 12 (13-48) | 0 |
//! | Boot framebuffer | tag, rights (5-8) | 0 |
//! | Power | tag | 0 |
//!
//! **Bindings** (C12). A copy that a thread keeps of an endpoint or a
//! scheduling context presented to it records its role in its own encoding
//! ([`Binding`]), so its unbind
//! step depends only on the capability, never on the slot's index (kernel
//! specification, "Derivation and revocation", "What moves"). The thread is
//! the object that holds the slot: its address rounded down to the thread's
//! 2 KiB. A thread's root CNode and address space are plain copies: the
//! kernel checks for them whenever it picks the thread to run, so they need
//! no unbind step. C14 adds a thread's bound eventcount (slot 6) and IPC
//! buffer (slot 7, a frame's copy), and a wait-set entry's copy of its
//! eventcount, which records its set's size so its unbind step finds the
//! set by rounding its slot's address down (kernel specification K07).
//! C13b's interrupt handler keeps a plain copy of its eventcount in its
//! slot 1, with no role: nothing points back from the eventcount to the
//! handler, so deleting the copy needs no unbind step, and the interrupt
//! path checks the slot holds an eventcount (kernel specification K07).
//!
//! **Interrupts** (C13b; ADR 0055). Interrupt control names the interrupt
//! controller, not memory. A handler names its entry of the kernel's
//! interrupt table, taken from boot memory: an object with two slots, so its
//! last capability becomes a zombie. The ITS's shared tables are made from
//! untyped memory into slots of a kernel page that no lookup reaches, and
//! never copy (K40). An ITS device is made from untyped memory too, and
//! copies like any object.
//!
//! C15 adds memory objects (ADR 0057). A pager capability and a
//! memory-object capability that name one record are one object
//! ([`Cap::same_object`]). A mapping record keeps a copy of its memory
//! object's capability, or of a device memory object's, in its first 32
//! bytes, in the mapping role, so its unbind step finds the record by
//! rounding its slot's address down to 128 bytes; a thread keeps its IPC
//! buffer's memory object in slot 7, with the page's offset in word 1; and
//! a pager-backed memory object keeps its pager's endpoint in its slot 1,
//! in the pager-endpoint role (kernel specification K07 and K29); and a
//! read-through clone keeps, in its slot 1, a read-only copy of the
//! memory-object capability it was cloned from, in the read-through role,
//! a child of it; a clone of such a clone keeps another copy beside the
//! cloned clone's (K78).
//!
//! C17a adds the log ring's capability (ADR 0042, rule 5; ADR 0059, rule
//! 1): it names the kernel's one log ring, not memory, so it is a kind of
//! rights alone, as scheduling control is a kind of a core alone. It
//! copies and mints like any capability, and has no slots, queue or
//! zombie: the ring is never destroyed.
//!
//! **Devices and DMA** (C20a; ADR 0075, rules 2 to 4). Device control names
//! a range of PCIe requester IDs, the segment in an ID's bits 16 to 31, not
//! memory. A copy may have a narrower range ([`crate::ops`]'s
//! `narrow_device_control`), so one device-control capability descends from
//! another when its range lies within the other's. A device is made from
//! untyped memory, copies like any object, and keeps [`DEVICE_SLOTS`]
//! slots: slot 0 the park slot, and the rest its DMA mappings' copies of
//! their memory objects' capabilities ([`Binding::Dma`]), so its last
//! capability becomes a zombie. The SMMUv3's shared tables live as the
//! ITS's do: in slots of a kernel page that no lookup reaches, never
//! copied, and stepped past by a revocation ([`Cap::is_hardware_table`]).
//!
//! **Power** (C72; ADR 0081, rule 1). The power capability turns the machine
//! off or resets it. There is one machine, so it names nothing more, as
//! interrupt control doesn't. It never copies, so the root server, which gets
//! the only one, can't pass one on, and it has no children.
//!
//! C16 adds jobs (ADR 0058). A job capability and a job-memory capability
//! that name one 2 KiB job record are one object ([`Cap::same_object`]),
//! as a memory object and its pager capability are: the job-memory kind is
//! the memory server's narrower capability, which lends, takes back, reads
//! accounts, lists pieces and answers memory requests, and nothing else
//! (kernel specification K53). A job keeps its memory endpoint's copy in its slot
//! 1, in the memory-endpoint role, and its first eight object pieces'
//! untyped capabilities in slots 2 to 9 ([`JOB_SLOTS`]). An untyped
//! capability of at most 2^26 bytes names its job in word 1, beside its
//! watermark, so the job it charges is found from the capability alone
//! (K04); a larger one is the root job's. An object piece's capability,
//! which only the job holds, is marked in word 0 ([`Piece`]): a binding,
//! made from its giver's untyped capability as seL4 copies one, and the
//! giver's child ([`crate::ops::bind_piece`]). The copy its process
//! retypes from is a plain untyped capability of the job, the binding's
//! child. A job keeps an anchor word, as a thread does ([`JOB_ANCHOR`]),
//! so that a listing of its parent can place a job capability before it.
//!
//! **Binding codes** are four bits ([`Binding`]). The roles' fields are
//! narrower in the kinds that hold few roles, so each kind maps its own
//! field: an endpoint's three bits hold 1 for a fault endpoint, 2 for a
//! timeout endpoint, 3 for a pager endpoint and 4 for a job's memory
//! endpoint (C16, which widened the field from two bits); a scheduling context's
//! and an eventcount's hold their roles' codes; a memory object's and a
//! device memory object's four bits hold the code itself.
//!
//! Physical and virtual addresses are below 2^48. Every other bit is zero,
//! and [`Cap::decode`] refuses words that don't re-encode to themselves, so
//! a corrupt slot is caught rather than misread. No encoding holds an ID
//! (ADR 0050, rule 1).

use kmem::untyped::{
    ADDRESS_SPACE_BITS, ENDPOINT_BITS, EVENTCOUNT_BITS, JOB_BITS, MAX_BITS, MAX_DMA_DEVICE_BITS,
    MAX_ITS_DEVICE_BITS, MAX_ITS_TABLE_BITS, MAX_RADIX, MAX_SCHED_CONTEXT_BITS,
    MAX_SMMU_TABLE_BITS, MAX_WAIT_SET_BITS, MEMORY_OBJECT_BITS, MIN_BITS, MIN_DMA_DEVICE_BITS,
    MIN_ITS_DEVICE_BITS, MIN_ITS_TABLE_BITS, MIN_RADIX, MIN_SCHED_CONTEXT_BITS,
    MIN_SMMU_TABLE_BITS, MIN_WAIT_SET_BITS, REPLY_BITS, THREAD_BITS,
};
use kmem::{BLOCK_1G, BLOCK_2M, PAGE_SIZE};

use crate::SLOT_BITS;
use crate::rights::Rights;

const TAG_NULL: u64 = 0;
const TAG_UNTYPED: u64 = 1;
const TAG_CNODE: u64 = 2;
const TAG_FRAME: u64 = 3;
const TAG_ADDRESS_SPACE: u64 = 4;
const TAG_ENDPOINT: u64 = 5;
const TAG_ZOMBIE: u64 = 6;
const TAG_THREAD: u64 = 7;
const TAG_SCHED_CONTEXT: u64 = 8;
const TAG_SCHED_CONTROL: u64 = 9;
const TAG_REPLY: u64 = 10;
const TAG_EVENTCOUNT: u64 = 11;
const TAG_WAIT_SET: u64 = 12;
const TAG_MEMORY_OBJECT: u64 = 13;
const TAG_PAGER: u64 = 14;
const TAG_DEVICE_MEMORY: u64 = 15;
const TAG_JOB: u64 = 16;
const TAG_JOB_MEMORY: u64 = 17;
const TAG_LOG_RING: u64 = 18;
/// The bits of a log-ring capability's badge (C19a): the kernel's tag for
/// a holder's records, `user:` and the badge in hexadecimal, has 16 octets
/// (ADR 0042, rule 2), so 11 digits.
pub const LOG_BADGE_BITS: u32 = 44;
// Tags 28 to 31 are unused.
const TAG_BOOT_FRAMEBUFFER: u64 = 19;
const TAG_IRQ_CONTROL: u64 = 20;
const TAG_IRQ_HANDLER: u64 = 21;
const TAG_ITS_TABLE: u64 = 22;
const TAG_ITS_DEVICE: u64 = 23;
const TAG_DEVICE_CONTROL: u64 = 24;
const TAG_DEVICE: u64 = 25;
const TAG_SMMU_TABLE: u64 = 26;
const TAG_POWER: u64 = 27;

/// Slots in a memory object's record: slot 0 is the park slot, slot 1 holds
/// a pager-backed object's copy of its pager's endpoint (C15; kernel
/// specification K07).
pub const MEMORY_OBJECT_SLOTS: u64 = 2;
/// The pages a memory object may hold: 2^36, six levels of its page index
/// (C15; kernel specification, "Memory objects and mappings").
pub const MAX_OBJECT_PAGES: u64 = 1 << 36;
/// Where a mapping record's copy of its memory object's capability lies:
/// its first 32 bytes, so its slot's address rounded down to the record's
/// 128 bytes finds the record (C15).
pub const MAPPING_RECORD_BITS: u32 = 7;

/// Slots in a thread: slot 0 is the park slot; slots 1 to 7 hold its root
/// CNode, address space, fault endpoint, timeout endpoint, scheduling
/// context, bound eventcount (C14) and IPC buffer (C14, K29) (kernel
/// specification K07).
pub const THREAD_SLOTS: u64 = 8;
/// Where a thread keeps its anchor word, from its start: the slot of the
/// first capability to it in the derivation tree's order, as a link is
/// kept ([`crate::mdb`], "Anchors"), or 0 for none. It is the first word
/// of the 320 bytes C15 kept at 0x6C0 (C16; kernel specification K41).
pub const THREAD_ANCHOR: u64 = 0x6C0;

/// Slots in a job's record (C16; kernel specification K07): slot 0 is the
/// park slot, slot 1 holds its memory endpoint's copy
/// ([`Binding::MemoryEndpoint`]), and slots 2 to 9 hold its first eight
/// object pieces' untyped capabilities ([`JOB_PIECE_SLOT`]).
pub const JOB_SLOTS: u64 = 10;
/// The job slot that holds its memory endpoint's copy (C16).
pub const JOB_MEMORY_ENDPOINT_SLOT: u64 = 1;
/// Where a job keeps its anchor word, from its record's start: the slot of
/// the first capability to it in the derivation tree's order, a job or
/// job-memory capability or its zombie, kept as [`THREAD_ANCHOR`] is
/// ([`crate::mdb`], "Anchors"), or 0 for none. It is the record's spare
/// word at 0x238, which `kjob`'s layout names (C16; kernel specification
/// K41).
pub const JOB_ANCHOR: u64 = 0x238;
/// The first job slot that holds an object piece's untyped capability
/// (C16); the job's later pieces live in piece records.
pub const JOB_PIECE_SLOT: u64 = 2;
/// The largest untyped piece that names its job in its capability: 2^26
/// bytes, 64 MiB. Its watermark then fits word 1's low 27 bits, and the job
/// record's address, shifted right by [`JOB_BITS`], the other 37 (C16;
/// kernel specification K04). A job's pieces are never larger.
pub const MAX_JOB_PIECE_BITS: u8 = 26;
/// The bits of word 1 an untyped capability of at most
/// [`MAX_JOB_PIECE_BITS`] keeps its watermark in.
const WATERMARK_BITS: u32 = MAX_JOB_PIECE_BITS as u32 + 1;

/// Addresses are below 2^48.
const ADDR_MASK: u64 = (1 << 48) - 1;
/// Where an address space's record starts, past its level-0 table.
pub const RECORD_OFFSET: u64 = 4096;
/// The record's header: the ASID word, C15's job and mapping-tree words,
/// and C17a's word for the kernel interface library's code mapping
/// (`kvm::space`).
pub const RECORD_HEADER: u64 = 32;
/// Slots in an address space's record: the park slot alone. Its mappings'
/// copies live in their mapping records (C15), so C11's binding slots,
/// which nothing bound into from C15, went with C16 (kernel specification
/// K07). The rest of the record's page is spare.
pub const RECORD_SLOTS: u64 = 1;

/// log2 of an interrupt handler's entry: 128 bytes (C13b; kernel
/// specification K07). The kernel checks it agrees with `kirq`'s.
pub const HANDLER_BITS: u32 = 7;
/// Slots in a handler's entry: slot 0 is the park slot, and slot 1 holds the
/// bound eventcount's copy.
pub const HANDLER_SLOTS: u64 = 2;

/// Slots in a device: slot 0 is the park slot, and slots 1 to 63 hold its
/// DMA mappings' copies of their memory objects' capabilities (C20a; ADR
/// 0075, rule 2; [`Binding::Dma`]).
pub const DEVICE_SLOTS: u64 = 64;

/// The largest guard: seL4 on 64-bit keeps the guard size in six bits.
pub const MAX_GUARD_BITS: u8 = 63;

const fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1 << bits) - 1
    }
}

/// A frame's size: 4 KiB, 2 MiB or 1 GiB, as AArch64 maps them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameSize {
    Small,
    Large,
    Huge,
}

impl FrameSize {
    /// The size in bytes.
    pub const fn bytes(self) -> u64 {
        match self {
            FrameSize::Small => PAGE_SIZE,
            FrameSize::Large => BLOCK_2M,
            FrameSize::Huge => BLOCK_1G,
        }
    }

    const fn code(self) -> u64 {
        match self {
            FrameSize::Small => 0,
            FrameSize::Large => 1,
            FrameSize::Huge => 2,
        }
    }

    const fn from_code(code: u64) -> Option<FrameSize> {
        match code {
            0 => Some(FrameSize::Small),
            1 => Some(FrameSize::Large),
            2 => Some(FrameSize::Huge),
            _ => None,
        }
    }
}

/// The role of a copy the kernel keeps (module docs). Each role fits one
/// kind: the endpoints' roles an endpoint, the context's a scheduling
/// context, the eventcount's roles an eventcount, the IPC buffer's a frame
/// (C15: a memory object). An object piece's untyped capability is a
/// binding too (C16), with no code here: it records its role in
/// [`Piece`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Binding {
    /// The thread's fault endpoint, in thread slot 3.
    FaultEndpoint,
    /// The thread's timeout endpoint, in thread slot 4.
    TimeoutEndpoint,
    /// The thread's scheduling context, in thread slot 5.
    Context,
    /// The thread's bound eventcount, in thread slot 6 (C14; ADR 0053,
    /// rule 5).
    BoundEventcount,
    /// The frame that backs the thread's IPC buffer, in thread slot 7 (C14;
    /// kernel specification K29), as seL4's `tcbBuffer` holds a frame.
    IpcBuffer,
    /// A wait-set entry's copy of its eventcount, in one of the wait set's
    /// slots (C14; ADR 0053, rule 4). Not a thread's.
    WaitSetEntry,
    /// A mapping record's copy of its memory object's capability, or of a
    /// device memory object's, in the record's first 32 bytes (C15; ADR
    /// 0057, rule 3). Not a thread's.
    Mapping,
    /// A pager-backed memory object's copy of its pager's endpoint, in the
    /// object's slot 1 (C15; ADR 0057, rule 6). Not a thread's.
    PagerEndpoint,
    /// A read-through clone's copy of its root's memory-object capability,
    /// read only, in the clone's slot 1 (C15; ADR 0049, rule 4; ADR 0057,
    /// rule 4; kernel specification K78). Not a thread's.
    ReadThrough,
    /// A job's copy of its memory endpoint's capability, badged, in the
    /// job's slot 1 (C16; ADR 0058, rule 6; kernel specification K51). Not
    /// a thread's.
    MemoryEndpoint,
    /// A device's DMA mapping's copy of its memory object's capability, in
    /// one of the device's slots 1 to 63 (C20a; ADR 0049, rule 4; ADR 0075,
    /// rule 2). Not a thread's.
    Dma,
}

impl Binding {
    /// The role's code, in four bits (module docs). A frame records its one
    /// role in a bit of its own instead, and an endpoint its roles in a
    /// field of three bits, 51 to 53 (C16; [`Binding::endpoint_code`]).
    const fn code(b: Option<Binding>) -> u64 {
        match b {
            None => 0,
            Some(Binding::FaultEndpoint) => 1,
            Some(Binding::TimeoutEndpoint) => 2,
            Some(Binding::Context) => 3,
            Some(Binding::BoundEventcount) => 4,
            Some(Binding::IpcBuffer) => 5,
            Some(Binding::WaitSetEntry) => 6,
            Some(Binding::Mapping) => 7,
            Some(Binding::PagerEndpoint) => 8,
            Some(Binding::ReadThrough) => 9,
            Some(Binding::MemoryEndpoint) => 10,
            Some(Binding::Dma) => 11,
        }
    }

    const fn from_code(code: u64) -> Option<Binding> {
        match code {
            1 => Some(Binding::FaultEndpoint),
            2 => Some(Binding::TimeoutEndpoint),
            3 => Some(Binding::Context),
            4 => Some(Binding::BoundEventcount),
            5 => Some(Binding::IpcBuffer),
            6 => Some(Binding::WaitSetEntry),
            7 => Some(Binding::Mapping),
            8 => Some(Binding::PagerEndpoint),
            9 => Some(Binding::ReadThrough),
            10 => Some(Binding::MemoryEndpoint),
            11 => Some(Binding::Dma),
            _ => None,
        }
    }

    /// An endpoint's role in its three-bit field: 1 a fault endpoint, 2 a
    /// timeout endpoint, 3 a pager endpoint (C15), 4 a job's memory
    /// endpoint (C16). Any other role doesn't fit an endpoint, and encodes
    /// as none ([`Cap::is_valid`] refuses it).
    const fn endpoint_code(b: Option<Binding>) -> u64 {
        match b {
            Some(Binding::FaultEndpoint) => 1,
            Some(Binding::TimeoutEndpoint) => 2,
            Some(Binding::PagerEndpoint) => 3,
            Some(Binding::MemoryEndpoint) => 4,
            _ => 0,
        }
    }

    const fn from_endpoint_code(code: u64) -> Option<Binding> {
        match code {
            1 => Some(Binding::FaultEndpoint),
            2 => Some(Binding::TimeoutEndpoint),
            3 => Some(Binding::PagerEndpoint),
            4 => Some(Binding::MemoryEndpoint),
            _ => None,
        }
    }

    /// Whether a thread keeps copies in this role, in one of its slots.
    pub const fn is_thread_role(self) -> bool {
        !matches!(
            self,
            Binding::WaitSetEntry
                | Binding::Mapping
                | Binding::PagerEndpoint
                | Binding::ReadThrough
                | Binding::MemoryEndpoint
                | Binding::Dma
        )
    }

    /// The thread slot that holds a copy in this role. A wait-set entry, a
    /// mapping, a pager endpoint, a read-through root, a job's memory
    /// endpoint and a DMA mapping aren't a thread's
    /// ([`Binding::is_thread_role`]): for them this is 0, the park slot,
    /// which never holds a binding, so it names no binding slot.
    pub const fn thread_slot(self) -> u64 {
        match self {
            Binding::FaultEndpoint => 3,
            Binding::TimeoutEndpoint => 4,
            Binding::Context => 5,
            Binding::BoundEventcount => 6,
            Binding::IpcBuffer => 7,
            Binding::WaitSetEntry
            | Binding::Mapping
            | Binding::PagerEndpoint
            | Binding::ReadThrough
            | Binding::MemoryEndpoint
            | Binding::Dma => 0,
        }
    }

    const fn fits_endpoint(b: Option<Binding>) -> bool {
        matches!(
            b,
            None | Some(
                Binding::FaultEndpoint
                    | Binding::TimeoutEndpoint
                    | Binding::PagerEndpoint
                    | Binding::MemoryEndpoint
            )
        )
    }

    const fn fits_memory_object(b: Option<Binding>) -> bool {
        matches!(
            b,
            None | Some(
                Binding::IpcBuffer | Binding::Mapping | Binding::ReadThrough | Binding::Dma
            )
        )
    }

    const fn fits_device_memory(b: Option<Binding>) -> bool {
        matches!(b, None | Some(Binding::Mapping))
    }

    const fn fits_context(b: Option<Binding>) -> bool {
        matches!(b, None | Some(Binding::Context))
    }

    const fn fits_eventcount(b: Option<Binding>) -> bool {
        matches!(
            b,
            None | Some(Binding::BoundEventcount | Binding::WaitSetEntry)
        )
    }

    const fn fits_frame(b: Option<Binding>) -> bool {
        matches!(b, None | Some(Binding::IpcBuffer))
    }
}

/// Which object a zombie is finishing: the kinds that have slots, and the
/// kinds that have queues of waiting threads (C14). Its code is four bits
/// of word 0, bits 5 to 7 and 56: 0 to 5 C11's to C14's, 6 C15's, 7
/// C13b's, 8 C16's, 9 C20a's. C16 widened the field into bit 56, which the
/// zombie's pointer, in bits 14 to 55, leaves free.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ZombieKind {
    /// A CNode of `2^radix` slots.
    CNode { radix: u8 },
    /// An address space: its record's slots.
    AddressSpace,
    /// A thread: its eight slots (C12).
    Thread,
    /// A wait set of `2^bits` bytes: the slots of its first half (C14).
    WaitSet { bits: u8 },
    /// An endpoint with its queue still to drain (C14): a queue zombie.
    Endpoint,
    /// An eventcount with its waiters still to release (C14): a queue
    /// zombie.
    Eventcount,
    /// A memory object (C15): it drains first, its mappings, IPC buffers,
    /// clones, waiters and pages, then clears its two slots.
    MemoryObject,
    /// An interrupt handler: its entry's two slots (C13b).
    IrqHandler,
    /// A job (C16): it drains first, which ends the job and everything it
    /// made, its child jobs included, then clears its ten slots
    /// ([`JOB_SLOTS`]; kernel specification, "Ending a job").
    Job,
    /// A device of `2^bits` bytes (C20a): its [`DEVICE_SLOTS`] slots. The
    /// kernel stops the device's stream when it makes the zombie, before
    /// the first slot is cleared.
    Device { bits: u8 },
}

impl ZombieKind {
    /// Whether this is a queue zombie: an endpoint or an eventcount, whose
    /// object has no slots, only waiters. Its zombie has an empty slot
    /// array, and each step of it releases one waiter (kernel
    /// specification, "Derivation and revocation"; ADR 0052, rule 2).
    pub const fn is_queue(self) -> bool {
        matches!(self, ZombieKind::Endpoint | ZombieKind::Eventcount)
    }

    /// Whether the zombie drains before it clears its slots (C15): an
    /// address space's mapping records and page tables, and a memory
    /// object's mappings, IPC buffers, clones, waiters and pages, go one
    /// item per step, as a queue zombie's waiters do; a job's drain is its
    /// end, one unit a step (C16). While it drains its count is its slots
    /// plus one ([`Cap::zombie`]).
    pub const fn drains_first(self) -> bool {
        matches!(
            self,
            ZombieKind::AddressSpace | ZombieKind::MemoryObject | ZombieKind::Job
        )
    }

    /// The kind's code, in four bits (the type's docs), and the radix or
    /// size bits it carries, 0 for a kind that has none.
    const fn code(self) -> (u64, u8) {
        match self {
            ZombieKind::CNode { radix } => (0, radix),
            ZombieKind::AddressSpace => (1, 0),
            ZombieKind::Thread => (2, 0),
            ZombieKind::Endpoint => (3, 0),
            ZombieKind::Eventcount => (4, 0),
            ZombieKind::WaitSet { bits } => (5, bits),
            ZombieKind::MemoryObject => (6, 0),
            ZombieKind::IrqHandler => (7, 0),
            ZombieKind::Job => (8, 0),
            ZombieKind::Device { bits } => (9, bits),
        }
    }

    const fn from_code(code: u64, bits: u8) -> Option<ZombieKind> {
        Some(match code {
            0 => ZombieKind::CNode { radix: bits },
            1 => ZombieKind::AddressSpace,
            2 => ZombieKind::Thread,
            3 => ZombieKind::Endpoint,
            4 => ZombieKind::Eventcount,
            5 => ZombieKind::WaitSet { bits },
            6 => ZombieKind::MemoryObject,
            7 => ZombieKind::IrqHandler,
            8 => ZombieKind::Job,
            9 => ZombieKind::Device { bits },
            _ => return None,
        })
    }
}

/// The role of an object piece's untyped capability, which the job holds in
/// its record (C16; ADR 0047, rule 3; kernel specification, "Job memory").
/// Every role's capability is a binding ([`Cap::is_binding`]): deleting
/// it runs its unbind hook, which takes the piece out of its job.
///
/// A reserved or borrowed piece is made from its giver's untyped
/// capability, as seL4 copies one, and is the giver's child in the
/// derivation tree ([`crate::ops::bind_piece`]): a reserved piece from
/// untyped memory of the parent job, a borrowed one from the pool's
/// untyped memory, which is the root job's. So pieces nest along the job
/// tree, and a holder of an ancestor capability can revoke a piece and
/// everything made from it; a revocation deletes such a binding only once
/// its descendants are gone ([`crate::mdb::first_deletable_child`]). A
/// device piece is device memory moved into the binding with its place in
/// the tree kept. Its process gets a child copy, a plain untyped capability
/// of the job, and retypes from that. The role is word 0's bits 48 to 50:
/// bit 48 marks a piece, bit 49 a borrowed one, bit 50 a device one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Piece {
    /// RAM carved from the job's reservation (ADR 0058, rule 3).
    Reserved,
    /// RAM lent from the node's pool, above the reservation (ADR 0058,
    /// rule 4): the memory server may take it back once it is empty.
    Borrowed,
    /// Device memory, given to the job so that its device memory objects
    /// end with it. It counts against no reservation or limit (ADR 0058,
    /// rule 2).
    Device,
}

impl Piece {
    /// The role's three bits, from bit 48 (the type's docs).
    const fn bits(p: Option<Piece>) -> u64 {
        match p {
            None => 0,
            Some(Piece::Reserved) => 1,
            Some(Piece::Borrowed) => 0b011,
            Some(Piece::Device) => 0b101,
        }
    }

    const fn from_bits(b: u64) -> Option<Piece> {
        match b {
            1 => Some(Piece::Reserved),
            0b011 => Some(Piece::Borrowed),
            0b101 => Some(Piece::Device),
            // 0 is no piece; anything else re-encodes differently, and
            // decode refuses it.
            _ => None,
        }
    }
}

/// The capability slots of a wait set of `2^bits` bytes: its first half,
/// `2^(bits - 6)` slots of 32 bytes. Slot 0 is the park slot; slot i holds
/// entry i's eventcount (C14; kernel specification K07 and K33).
pub const fn wait_set_slots(bits: u8) -> u64 {
    if bits < MIN_WAIT_SET_BITS || bits > MAX_WAIT_SET_BITS {
        0
    } else {
        1 << (bits - 6)
    }
}

/// The kind of object a capability names, as identify reports it (ADR 0047,
/// rule 3). An empty slot and a zombie are both [`Kind::Null`]: a zombie is
/// a deletion in progress, and names nothing a holder can use.
/// [`Kind::code`] is the number the private ABI reports for it (C17a).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Null,
    Untyped,
    CNode,
    Frame,
    AddressSpace,
    Endpoint,
    Thread,
    SchedContext,
    SchedControl,
    Reply,
    Eventcount,
    WaitSet,
    MemoryObject,
    Pager,
    DeviceMemory,
    // C13b's kinds. An ITS table names none: no lookup reaches one, so
    // identify never meets it.
    IrqControl,
    IrqHandler,
    ItsDevice,
    // C16's kinds.
    Job,
    JobMemory,
    // C17a's.
    LogRing,
    // C20a's. An SMMU table names none, as an ITS table.
    DeviceControl,
    Device,
    // C24's.
    BootFramebuffer,
    // C72's.
    Power,
}

impl Kind {
    /// The kind's code in C17a's private ABI: its capabilities' tag
    /// (module docs). `cnode/identify` returns it, and `untyped/retype`
    /// takes it; the kernel interface library maps it to the public kind,
    /// and `kabi::kind` names each value (kernel specification K75).
    /// [`Kind::Null`] is 0, for an empty slot and a zombie alike.
    pub const fn code(self) -> u8 {
        (match self {
            Kind::Null => TAG_NULL,
            Kind::Untyped => TAG_UNTYPED,
            Kind::CNode => TAG_CNODE,
            Kind::Frame => TAG_FRAME,
            Kind::AddressSpace => TAG_ADDRESS_SPACE,
            Kind::Endpoint => TAG_ENDPOINT,
            Kind::Thread => TAG_THREAD,
            Kind::SchedContext => TAG_SCHED_CONTEXT,
            Kind::SchedControl => TAG_SCHED_CONTROL,
            Kind::Reply => TAG_REPLY,
            Kind::Eventcount => TAG_EVENTCOUNT,
            Kind::WaitSet => TAG_WAIT_SET,
            Kind::MemoryObject => TAG_MEMORY_OBJECT,
            Kind::Pager => TAG_PAGER,
            Kind::DeviceMemory => TAG_DEVICE_MEMORY,
            Kind::IrqControl => TAG_IRQ_CONTROL,
            Kind::IrqHandler => TAG_IRQ_HANDLER,
            Kind::ItsDevice => TAG_ITS_DEVICE,
            Kind::Job => TAG_JOB,
            Kind::JobMemory => TAG_JOB_MEMORY,
            Kind::LogRing => TAG_LOG_RING,
            Kind::BootFramebuffer => TAG_BOOT_FRAMEBUFFER,
            Kind::DeviceControl => TAG_DEVICE_CONTROL,
            Kind::Device => TAG_DEVICE,
            Kind::Power => TAG_POWER,
        }) as u8
    }
}

/// Which of the ITS's shared tables an ITS table is (C13b; K38).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ItsRole {
    CommandQueue,
    DeviceTable,
    CollectionTable,
}

impl ItsRole {
    const fn code(self) -> u64 {
        match self {
            ItsRole::CommandQueue => 0,
            ItsRole::DeviceTable => 1,
            ItsRole::CollectionTable => 2,
        }
    }

    const fn from_code(code: u64) -> Option<ItsRole> {
        match code {
            0 => Some(ItsRole::CommandQueue),
            1 => Some(ItsRole::DeviceTable),
            2 => Some(ItsRole::CollectionTable),
            _ => None,
        }
    }
}

/// Which of the SMMUv3's shared tables an SMMU table is (C20a; K85).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SmmuRole {
    StreamTable,
    CommandQueue,
    EventQueue,
}

impl SmmuRole {
    const fn code(self) -> u64 {
        match self {
            SmmuRole::StreamTable => 0,
            SmmuRole::CommandQueue => 1,
            SmmuRole::EventQueue => 2,
        }
    }

    const fn from_code(code: u64) -> Option<SmmuRole> {
        match code {
            0 => Some(SmmuRole::StreamTable),
            1 => Some(SmmuRole::CommandQueue),
            2 => Some(SmmuRole::EventQueue),
            _ => None,
        }
    }
}

/// A capability, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cap {
    /// No capability.
    Null,
    /// Untyped memory: a piece of `2^bits` bytes at `base`, with its
    /// watermark, as seL4 keeps it in the capability (ADR 0048, rule 1).
    /// `job` is the record of the job its objects are charged to, 0 for the
    /// root job; only a piece of at most [`MAX_JOB_PIECE_BITS`] names a
    /// job, and a larger one is always the root job's (C16; K04). Retype
    /// and copy keep the job. `piece` is set only on an object piece's
    /// capability, which its job keeps ([`Piece`]); a copy drops it.
    Untyped {
        base: u64,
        bits: u8,
        device: bool,
        watermark: u64,
        job: u64,
        piece: Option<Piece>,
    },
    /// A CNode of `2^radix` slots at `ptr`, with the guard that lookup
    /// consumes before its index (ADR 0049, rule 1).
    CNode {
        ptr: u64,
        radix: u8,
        guard_size: u8,
        guard: u64,
    },
    /// A frame. `binding` is set only on the copy a thread keeps of its
    /// IPC buffer's frame, in thread slot 7 (C14; K29). C11's frame
    /// mappings, a frame's copy in an address space's record, went with
    /// C16: memory objects are what a space maps (C15; K07).
    Frame {
        base: u64,
        size: FrameSize,
        device: bool,
        rights: Rights,
        binding: Option<Binding>,
    },
    /// An address space: its level-0 table, then its record.
    AddressSpace { base: u64, rights: Rights },
    /// An endpoint, with its badge (0 is unbadged; ADR 0049, rule 3). Its
    /// operations are C14's. `binding` is set only on a thread's copy of
    /// its fault or timeout endpoint (C12), a memory object's copy of its
    /// pager's endpoint (C15), or a job's copy of its memory endpoint
    /// (C16).
    Endpoint {
        ptr: u64,
        rights: Rights,
        badge: u64,
        binding: Option<Binding>,
    },
    /// An object whose last capability is being deleted: slots `[0, n)` of
    /// its slot array are still to clear (kernel specification, "Derivation
    /// and revocation").
    Zombie { kind: ZombieKind, ptr: u64, n: u64 },
    /// A thread (C12; ADR 0051). The read right reads its state and
    /// registers; the write right does everything else (kernel
    /// specification, "Rights by object type").
    Thread { ptr: u64, rights: Rights },
    /// A scheduling context of `2^bits` bytes (C12; ADR 0051, rule 1). It
    /// carries no rights, as in seL4, and its badge lives in the object.
    /// `binding` is set only on the copy its thread keeps.
    SchedContext {
        ptr: u64,
        bits: u8,
        binding: Option<Binding>,
    },
    /// The scheduling control of core `core` (C12): it configures
    /// scheduling contexts for that core, as seL4's `SchedControl`. It names
    /// no memory, and copies like any capability, as in seL4 17.0.0's
    /// `deriveCap`.
    SchedControl { core: u8 },
    /// A reply object (C12; seL4 MCS). The grant right lets a reply carry
    /// capabilities (C14).
    Reply { ptr: u64, rights: Rights },
    /// An eventcount (C14; ADR 0053). The write right advances it, the read
    /// right reads and waits on it. `binding` is set only on a thread's
    /// copy of its bound eventcount, or a wait-set entry's copy; an entry's
    /// copy records its set's size bits in `set_bits`, which is 0 on every
    /// other eventcount capability.
    Eventcount {
        ptr: u64,
        rights: Rights,
        binding: Option<Binding>,
        set_bits: u8,
    },
    /// A wait set of `2^bits` bytes (C14; ADR 0053, rule 4; K33). The write
    /// right adds and removes entries, the read right waits (K32).
    WaitSet { ptr: u64, bits: u8, rights: Rights },
    /// A memory object, by its 512-byte record (C15; ADR 0057). The read
    /// right maps it readable, the write right writable. `binding` is set
    /// only on a mapping record's copy, on a thread's copy of its IPC
    /// buffer's object, whose `page` is the buffer's page in the object,
    /// or on a read-through clone's copy of its root's, which has the read
    /// right alone (K78); `page` is 0 on every other memory-object
    /// capability.
    MemoryObject {
        ptr: u64,
        rights: Rights,
        binding: Option<Binding>,
        page: u64,
    },
    /// A pager capability (C15; ADR 0057, rules 5 and 6): the same record
    /// as its memory object, so the two are one object. Its rights are the
    /// ceiling of the memory-object capabilities derived from it: read and
    /// write, write cleared for an immutable object.
    Pager { ptr: u64, rights: Rights },
    /// A device memory object (C15; ADR 0057, rule 1): `2^bits` bytes of
    /// device memory at `base`, with no record. `binding` is set only on a
    /// mapping record's copy. `non_cacheable` (maps normal non-cacheable)
    /// and `pages` (an exact length in pages, 0 for the whole range) are
    /// reserved: DEVICE_CREATE's retype makes both 0, and every copy keeps
    /// them, so from C15 a device memory object maps Device-nGnRE whole.
    /// The boot framebuffer, which they were meant for, is a contiguous
    /// memory object instead, since a GOP framebuffer is rarely aligned as
    /// a device memory object must be (kernel specification, "What the root
    /// server receives").
    DeviceMemory {
        base: u64,
        bits: u8,
        rights: Rights,
        non_cacheable: bool,
        pages: u64,
        binding: Option<Binding>,
    },
    /// The interrupt control capability (C13b; ADR 0055, rule 1): it makes
    /// handlers, asks for MSIs and sets the ITS up. It names no memory, and
    /// doesn't copy, as seL4's `deriveCap` nulls `IRQControl`; it can be
    /// moved. Handlers, their copies and their zombies descend from it.
    IrqControl,
    /// An interrupt handler (C13b; ADR 0055, rules 1 to 3): its entry of
    /// the kernel's interrupt table, 128 bytes at `ptr`. It carries no
    /// rights, as in seL4.
    IrqHandler { ptr: u64 },
    /// One of the ITS's shared tables, of `2^bits` bytes (C13b; K38 and
    /// K40). It lives only in a kernel page that no lookup reaches, can't be
    /// derived, and a revocation steps past it.
    ItsTable { ptr: u64, bits: u8, role: ItsRole },
    /// An ITS device of `2^bits` bytes: its header and its interrupt
    /// translation table (C13b). It carries no rights, as untyped memory.
    ItsDevice { ptr: u64, bits: u8 },
    /// A job, by its 2 KiB record (C16; ADR 0058). The read right lists
    /// and reads; the write right does everything else (kernel
    /// specification K53, "Rights by object type").
    Job { ptr: u64, rights: Rights },
    /// A job-memory capability (C16; ADR 0058, rule 9; kernel
    /// specification K53): the same record as its job, so the two are one
    /// object. It lends, takes back, reads accounts, lists pieces and
    /// answers memory requests, and nothing else, so it carries no rights: its kind fixes
    /// what it allows. It is made from a job capability with the write
    /// right ([`Cap::job_memory_of`]).
    JobMemory { ptr: u64 },
    /// The kernel log ring (C17a; ADR 0042, rule 5; kernel specification,
    /// "The log ring"). The read right reads its records and waits for
    /// more; the write right adds a record of the holder's (C19a), whose
    /// tag the kernel makes from `badge`. The badge is below
    /// 2^[`LOG_BADGE_BITS`], or 0 for none, and is set once, by a mint, as
    /// an endpoint's. It names no memory, and copies like any capability.
    LogRing { rights: Rights, badge: u64 },
    /// The boot framebuffer's kernel object (C24; ADR 0042, rule 6), which
    /// says whether the kernel still draws. The read right reads its state
    /// and its shape; the write right claims and retires it. There is one,
    /// so the capability names no memory: the pixels are a memory object of
    /// their own. It copies like any capability.
    BootFramebuffer { rights: Rights },
    /// Device control (C20a; ADR 0075, rule 3): it mints device
    /// capabilities for the requester IDs `first` to `last`, the segment in
    /// an ID's bits 16 to 31. It names no memory and carries no rights. A
    /// device isn't its child: revoking device control takes back the
    /// authority to mint, not the devices minted, which end with the
    /// untyped memory they were made from.
    DeviceControl { first: u32, last: u32 },
    /// A device of `2^bits` bytes (C20a; ADR 0075, rules 3 and 4): one PCIe
    /// requester ID, with its I/O address space and its MSI requests. It
    /// carries no rights, as an interrupt handler.
    Device { ptr: u64, bits: u8 },
    /// One of the SMMUv3's shared tables, of `2^bits` bytes (C20a; ADR
    /// 0075, rule 2; K85). As an ITS table, it lives only in a kernel page
    /// that no lookup reaches, can't be derived, and a revocation steps
    /// past it.
    SmmuTable { ptr: u64, bits: u8, role: SmmuRole },
    /// Power control (C72; ADR 0081, rule 1): it turns the machine off or
    /// resets it. It names no memory, carries no rights, and doesn't copy;
    /// it can be moved. Nothing descends from it.
    Power,
}

impl Cap {
    /// The two words of the capability. The fields must be in range, as
    /// every constructor in this crate makes them; [`Cap::is_valid`] says
    /// whether they are.
    pub const fn encode(&self) -> [u64; 2] {
        match *self {
            Cap::Null => [TAG_NULL, 0],
            Cap::Untyped {
                base,
                bits,
                device,
                watermark,
                job,
                piece,
            } => [
                TAG_UNTYPED
                    | (device as u64) << 5
                    | (bits as u64 & 63) << 6
                    | (base & ADDR_MASK & !mask(12))
                    | Piece::bits(piece) << 48,
                if bits <= MAX_JOB_PIECE_BITS {
                    (watermark & mask(WATERMARK_BITS))
                        | ((job & ADDR_MASK) >> JOB_BITS) << WATERMARK_BITS
                } else {
                    watermark
                },
            ],
            Cap::CNode {
                ptr,
                radix,
                guard_size,
                guard,
            } => [
                TAG_CNODE
                    | (radix as u64 & 63) << 5
                    | (guard_size as u64 & 63) << 11
                    | ((ptr & ADDR_MASK) >> 6) << 17,
                guard,
            ],
            Cap::Frame {
                base,
                size,
                device,
                rights,
                binding,
            } => {
                let w1 = (matches!(binding, Some(Binding::IpcBuffer)) as u64) << 3;
                [
                    TAG_FRAME
                        | (device as u64) << 5
                        | size.code() << 6
                        | (rights.bits() as u64) << 8
                        | ((base & ADDR_MASK) >> 12) << 16,
                    w1,
                ]
            }
            Cap::AddressSpace { base, rights } => [
                TAG_ADDRESS_SPACE
                    | (rights.bits() as u64) << 5
                    | (base & ADDR_MASK & !mask(ADDRESS_SPACE_BITS as u32)),
                0,
            ],
            Cap::Endpoint {
                ptr,
                rights,
                badge,
                binding,
            } => [
                TAG_ENDPOINT
                    | (rights.bits() as u64) << 5
                    | ((ptr & ADDR_MASK) >> 6) << 9
                    | Binding::endpoint_code(binding) << 51,
                badge,
            ],
            Cap::Job { ptr, rights } => [
                TAG_JOB | (rights.bits() as u64) << 5 | ((ptr & ADDR_MASK) >> JOB_BITS) << 9,
                0,
            ],
            Cap::JobMemory { ptr } => [TAG_JOB_MEMORY | ((ptr & ADDR_MASK) >> JOB_BITS) << 9, 0],
            Cap::Thread { ptr, rights } => [
                TAG_THREAD | (rights.bits() as u64) << 5 | ((ptr & ADDR_MASK) >> 11) << 9,
                0,
            ],
            Cap::SchedContext { ptr, bits, binding } => [
                TAG_SCHED_CONTEXT
                    | (bits as u64 & 15) << 5
                    | (Binding::code(binding) & 3) << 9
                    | ((ptr & ADDR_MASK) >> 8) << 11,
                0,
            ],
            Cap::SchedControl { core } => [TAG_SCHED_CONTROL | (core as u64) << 5, 0],
            Cap::Reply { ptr, rights } => [
                TAG_REPLY | (rights.bits() as u64) << 5 | ((ptr & ADDR_MASK) >> 7) << 9,
                0,
            ],
            Cap::Eventcount {
                ptr,
                rights,
                binding,
                set_bits,
            } => [
                TAG_EVENTCOUNT
                    | (rights.bits() as u64) << 5
                    | ((ptr & ADDR_MASK) >> 6) << 9
                    | (Binding::code(binding) & 7) << 51
                    | (set_bits as u64 & 15) << 54,
                0,
            ],
            Cap::WaitSet { ptr, bits, rights } => [
                TAG_WAIT_SET
                    | (rights.bits() as u64) << 5
                    | (bits as u64 & 15) << 9
                    | ((ptr & ADDR_MASK) >> 7) << 13,
                0,
            ],
            Cap::IrqControl => [TAG_IRQ_CONTROL, 0],
            Cap::Power => [TAG_POWER, 0],
            Cap::LogRing { rights, badge } => [TAG_LOG_RING | (rights.bits() as u64) << 5, badge],
            Cap::BootFramebuffer { rights } => {
                [TAG_BOOT_FRAMEBUFFER | (rights.bits() as u64) << 5, 0]
            }
            Cap::IrqHandler { ptr } => [TAG_IRQ_HANDLER | ((ptr & ADDR_MASK) >> 7) << 5, 0],
            Cap::ItsTable { ptr, bits, role } => [
                TAG_ITS_TABLE
                    | role.code() << 5
                    | (bits as u64 & 63) << 7
                    | ((ptr & ADDR_MASK) >> 12) << 13,
                0,
            ],
            Cap::ItsDevice { ptr, bits } => [
                TAG_ITS_DEVICE | (bits as u64 & 15) << 5 | ((ptr & ADDR_MASK) >> 9) << 9,
                0,
            ],
            Cap::DeviceControl { first, last } => {
                [TAG_DEVICE_CONTROL, first as u64 | (last as u64) << 32]
            }
            Cap::Device { ptr, bits } => [
                TAG_DEVICE
                    | (bits as u64 & 63) << 5
                    | (ptr & ADDR_MASK & !mask(MIN_DMA_DEVICE_BITS as u32)),
                0,
            ],
            Cap::SmmuTable { ptr, bits, role } => [
                TAG_SMMU_TABLE
                    | role.code() << 5
                    | (bits as u64 & 63) << 7
                    | ((ptr & ADDR_MASK) >> 12) << 13,
                0,
            ],
            Cap::MemoryObject {
                ptr,
                rights,
                binding,
                page,
            } => [
                TAG_MEMORY_OBJECT
                    | (rights.bits() as u64) << 5
                    | (Binding::code(binding) & 15) << 9
                    | ((ptr & ADDR_MASK) >> 9) << 13,
                page,
            ],
            Cap::Pager { ptr, rights } => [
                TAG_PAGER | (rights.bits() as u64) << 5 | ((ptr & ADDR_MASK) >> 9) << 13,
                0,
            ],
            Cap::DeviceMemory {
                base,
                bits,
                rights,
                non_cacheable,
                pages,
                binding,
            } => [
                TAG_DEVICE_MEMORY
                    | (rights.bits() as u64) << 5
                    | (non_cacheable as u64) << 9
                    | (bits as u64 & 63) << 10
                    | ((base & ADDR_MASK) >> 12) << 16
                    | (Binding::code(binding) & 15) << 52,
                pages,
            ],
            Cap::Zombie { kind, ptr, n } => {
                let (code, radix) = kind.code();
                [
                    TAG_ZOMBIE
                        | (code & 7) << 5
                        | (radix as u64 & 63) << 8
                        | ((ptr & ADDR_MASK) >> 6) << 14
                        | (code >> 3 & 1) << 56,
                    n,
                ]
            }
        }
    }

    /// The capability in two words, or `None` if they hold no valid
    /// capability: an unknown tag, a field out of range, or a stray bit.
    pub fn decode(w: [u64; 2]) -> Option<Cap> {
        let [w0, w1] = w;
        let cap = match w0 & 31 {
            TAG_NULL => Cap::Null,
            TAG_UNTYPED => {
                let bits = ((w0 >> 6) & 63) as u8;
                let (watermark, job) = if bits <= MAX_JOB_PIECE_BITS {
                    (
                        w1 & mask(WATERMARK_BITS),
                        (w1 >> WATERMARK_BITS) << JOB_BITS,
                    )
                } else {
                    (w1, 0)
                };
                Cap::Untyped {
                    base: w0 & ADDR_MASK & !mask(12),
                    bits,
                    device: w0 & 1 << 5 != 0,
                    watermark,
                    job,
                    piece: Piece::from_bits((w0 >> 48) & 7),
                }
            }
            TAG_CNODE => Cap::CNode {
                ptr: ((w0 >> 17) & mask(42)) << 6,
                radix: ((w0 >> 5) & 63) as u8,
                guard_size: ((w0 >> 11) & 63) as u8,
                guard: w1,
            },
            TAG_FRAME => Cap::Frame {
                base: ((w0 >> 16) & mask(36)) << 12,
                size: FrameSize::from_code((w0 >> 6) & 3)?,
                device: w0 & 1 << 5 != 0,
                rights: Rights::from_bits((w0 >> 8) as u8),
                binding: if w1 & 8 == 0 {
                    None
                } else {
                    Some(Binding::IpcBuffer)
                },
            },
            TAG_ADDRESS_SPACE => Cap::AddressSpace {
                base: w0 & ADDR_MASK & !mask(ADDRESS_SPACE_BITS as u32),
                rights: Rights::from_bits((w0 >> 5) as u8),
            },
            TAG_ENDPOINT => Cap::Endpoint {
                ptr: ((w0 >> 9) & mask(42)) << 6,
                rights: Rights::from_bits((w0 >> 5) as u8),
                badge: w1,
                binding: Binding::from_endpoint_code((w0 >> 51) & 7),
            },
            TAG_JOB => Cap::Job {
                ptr: ((w0 >> 9) & mask(37)) << JOB_BITS,
                rights: Rights::from_bits((w0 >> 5) as u8),
            },
            TAG_JOB_MEMORY => Cap::JobMemory {
                ptr: ((w0 >> 9) & mask(37)) << JOB_BITS,
            },
            TAG_THREAD => Cap::Thread {
                ptr: ((w0 >> 9) & mask(37)) << 11,
                rights: Rights::from_bits((w0 >> 5) as u8),
            },
            TAG_SCHED_CONTEXT => Cap::SchedContext {
                ptr: ((w0 >> 11) & mask(40)) << 8,
                bits: ((w0 >> 5) & 15) as u8,
                binding: Binding::from_code((w0 >> 9) & 3),
            },
            TAG_SCHED_CONTROL => Cap::SchedControl {
                core: (w0 >> 5) as u8,
            },
            TAG_REPLY => Cap::Reply {
                ptr: ((w0 >> 9) & mask(41)) << 7,
                rights: Rights::from_bits((w0 >> 5) as u8),
            },
            TAG_EVENTCOUNT => Cap::Eventcount {
                ptr: ((w0 >> 9) & mask(42)) << 6,
                rights: Rights::from_bits((w0 >> 5) as u8),
                binding: Binding::from_code((w0 >> 51) & 7),
                set_bits: ((w0 >> 54) & 15) as u8,
            },
            TAG_WAIT_SET => Cap::WaitSet {
                ptr: ((w0 >> 13) & mask(41)) << 7,
                bits: ((w0 >> 9) & 15) as u8,
                rights: Rights::from_bits((w0 >> 5) as u8),
            },
            TAG_IRQ_CONTROL => Cap::IrqControl,
            TAG_POWER => Cap::Power,
            TAG_LOG_RING => Cap::LogRing {
                rights: Rights::from_bits((w0 >> 5) as u8),
                badge: w1,
            },
            TAG_BOOT_FRAMEBUFFER => Cap::BootFramebuffer {
                rights: Rights::from_bits((w0 >> 5) as u8),
            },
            TAG_IRQ_HANDLER => Cap::IrqHandler {
                ptr: ((w0 >> 5) & mask(41)) << 7,
            },
            TAG_ITS_TABLE => Cap::ItsTable {
                ptr: ((w0 >> 13) & mask(36)) << 12,
                bits: ((w0 >> 7) & 63) as u8,
                role: ItsRole::from_code((w0 >> 5) & 3)?,
            },
            TAG_ITS_DEVICE => Cap::ItsDevice {
                ptr: ((w0 >> 9) & mask(39)) << 9,
                bits: ((w0 >> 5) & 15) as u8,
            },
            TAG_DEVICE_CONTROL => Cap::DeviceControl {
                first: w1 as u32,
                last: (w1 >> 32) as u32,
            },
            TAG_DEVICE => Cap::Device {
                ptr: w0 & ADDR_MASK & !mask(MIN_DMA_DEVICE_BITS as u32),
                bits: ((w0 >> 5) & 63) as u8,
            },
            TAG_SMMU_TABLE => Cap::SmmuTable {
                ptr: ((w0 >> 13) & mask(36)) << 12,
                bits: ((w0 >> 7) & 63) as u8,
                role: SmmuRole::from_code((w0 >> 5) & 3)?,
            },
            TAG_MEMORY_OBJECT => Cap::MemoryObject {
                ptr: ((w0 >> 13) & mask(39)) << 9,
                rights: Rights::from_bits((w0 >> 5) as u8),
                binding: Binding::from_code((w0 >> 9) & 15),
                page: w1,
            },
            TAG_PAGER => Cap::Pager {
                ptr: ((w0 >> 13) & mask(39)) << 9,
                rights: Rights::from_bits((w0 >> 5) as u8),
            },
            TAG_DEVICE_MEMORY => Cap::DeviceMemory {
                base: ((w0 >> 16) & mask(36)) << 12,
                bits: ((w0 >> 10) & 63) as u8,
                rights: Rights::from_bits((w0 >> 5) as u8),
                non_cacheable: w0 & 1 << 9 != 0,
                pages: w1,
                binding: Binding::from_code((w0 >> 52) & 15),
            },
            TAG_ZOMBIE => Cap::Zombie {
                kind: ZombieKind::from_code(
                    (w0 >> 5) & 7 | (w0 >> 56 & 1) << 3,
                    ((w0 >> 8) & 63) as u8,
                )?,
                ptr: ((w0 >> 14) & mask(42)) << 6,
                n: w1,
            },
            _ => return None,
        };
        // Every bit must belong to a field, and every field be in range.
        (cap.encode() == w && cap.is_valid()).then_some(cap)
    }

    /// Whether every field is in range and every address aligned.
    pub fn is_valid(&self) -> bool {
        let aligned = |a: u64, bits: u32| a & mask(bits) == 0 && a <= ADDR_MASK;
        match *self {
            Cap::Null => true,
            Cap::Untyped {
                base,
                bits,
                device,
                watermark,
                job,
                piece,
            } => {
                (MIN_BITS..=MAX_BITS).contains(&bits)
                    && aligned(base, bits as u32)
                    && watermark <= 1 << bits
                    // Only a piece of at most 2^26 bytes names a job (K04).
                    && (job == 0 || (bits <= MAX_JOB_PIECE_BITS && aligned(job, JOB_BITS as u32)))
                    // An object piece is a job's, never the root job's,
                    // and its role says whether it is device memory.
                    && match piece {
                        None => true,
                        Some(p) => {
                            job != 0
                                && bits <= MAX_JOB_PIECE_BITS
                                && device == matches!(p, Piece::Device)
                        }
                    }
            }
            Cap::CNode {
                ptr,
                radix,
                guard_size,
                guard,
            } => {
                (MIN_RADIX..=MAX_RADIX).contains(&radix)
                    && aligned(ptr, radix as u32 + SLOT_BITS)
                    && guard_ok(radix, guard_size, guard)
            }
            Cap::Frame {
                base,
                size,
                binding,
                ..
            } => aligned(base, size.bytes().trailing_zeros()) && Binding::fits_frame(binding),
            Cap::AddressSpace { base, .. } => aligned(base, ADDRESS_SPACE_BITS as u32),
            Cap::Endpoint { ptr, binding, .. } => {
                aligned(ptr, ENDPOINT_BITS as u32) && Binding::fits_endpoint(binding)
            }
            Cap::Thread { ptr, .. } => aligned(ptr, THREAD_BITS as u32),
            Cap::SchedContext { ptr, bits, binding } => {
                (MIN_SCHED_CONTEXT_BITS..=MAX_SCHED_CONTEXT_BITS).contains(&bits)
                    && aligned(ptr, bits as u32)
                    && Binding::fits_context(binding)
            }
            Cap::SchedControl { .. } => true,
            Cap::Reply { ptr, .. } => aligned(ptr, REPLY_BITS as u32),
            Cap::Eventcount {
                ptr,
                binding,
                set_bits,
                ..
            } => {
                aligned(ptr, EVENTCOUNT_BITS as u32)
                    && Binding::fits_eventcount(binding)
                    && if matches!(binding, Some(Binding::WaitSetEntry)) {
                        (MIN_WAIT_SET_BITS..=MAX_WAIT_SET_BITS).contains(&set_bits)
                    } else {
                        set_bits == 0
                    }
            }
            Cap::WaitSet { ptr, bits, .. } => {
                (MIN_WAIT_SET_BITS..=MAX_WAIT_SET_BITS).contains(&bits) && aligned(ptr, bits as u32)
            }
            Cap::IrqControl | Cap::BootFramebuffer { .. } | Cap::Power => true,
            Cap::LogRing { badge, .. } => badge >> LOG_BADGE_BITS == 0,
            Cap::IrqHandler { ptr } => aligned(ptr, HANDLER_BITS),
            Cap::ItsTable { ptr, bits, .. } => {
                (MIN_ITS_TABLE_BITS..=MAX_ITS_TABLE_BITS).contains(&bits)
                    && aligned(ptr, bits as u32)
            }
            Cap::ItsDevice { ptr, bits } => {
                (MIN_ITS_DEVICE_BITS..=MAX_ITS_DEVICE_BITS).contains(&bits)
                    && aligned(ptr, bits as u32)
            }
            Cap::DeviceControl { first, last } => first <= last,
            Cap::Device { ptr, bits } => {
                (MIN_DMA_DEVICE_BITS..=MAX_DMA_DEVICE_BITS).contains(&bits)
                    && aligned(ptr, bits as u32)
            }
            Cap::SmmuTable { ptr, bits, .. } => {
                (MIN_SMMU_TABLE_BITS..=MAX_SMMU_TABLE_BITS).contains(&bits)
                    && aligned(ptr, bits as u32)
            }
            Cap::MemoryObject {
                ptr, binding, page, ..
            } => {
                aligned(ptr, MEMORY_OBJECT_BITS as u32)
                    && Binding::fits_memory_object(binding)
                    && if matches!(binding, Some(Binding::IpcBuffer)) {
                        page < MAX_OBJECT_PAGES
                    } else {
                        page == 0
                    }
                    // A read-through clone's copy reads, and does nothing
                    // else (K78).
                    && (!matches!(binding, Some(Binding::ReadThrough))
                        || self.rights().bits() == Rights::READ.bits())
            }
            Cap::Pager { ptr, .. } => aligned(ptr, MEMORY_OBJECT_BITS as u32),
            Cap::Job { ptr, .. } | Cap::JobMemory { ptr } => aligned(ptr, JOB_BITS as u32),
            Cap::DeviceMemory {
                base,
                bits,
                non_cacheable,
                pages,
                binding,
                ..
            } => {
                (MIN_BITS..=MAX_BITS).contains(&bits)
                    && aligned(base, bits as u32)
                    && Binding::fits_device_memory(binding)
                    && pages <= 1 << (bits - MIN_BITS)
                    && (non_cacheable || pages == 0)
            }
            Cap::Zombie { kind, ptr, n } => match kind {
                ZombieKind::CNode { radix } => {
                    (MIN_RADIX..=MAX_RADIX).contains(&radix)
                        && aligned(ptr, radix as u32 + SLOT_BITS)
                        && n <= 1 << radix
                }
                ZombieKind::AddressSpace => {
                    aligned(ptr, ADDRESS_SPACE_BITS as u32) && n <= RECORD_SLOTS + 1
                }
                ZombieKind::MemoryObject => {
                    aligned(ptr, MEMORY_OBJECT_BITS as u32) && n <= MEMORY_OBJECT_SLOTS + 1
                }
                ZombieKind::Thread => aligned(ptr, THREAD_BITS as u32) && n <= THREAD_SLOTS,
                ZombieKind::WaitSet { bits } => {
                    (MIN_WAIT_SET_BITS..=MAX_WAIT_SET_BITS).contains(&bits)
                        && aligned(ptr, bits as u32)
                        && n <= wait_set_slots(bits)
                }
                ZombieKind::Endpoint => aligned(ptr, ENDPOINT_BITS as u32) && n <= 1,
                ZombieKind::Eventcount => aligned(ptr, EVENTCOUNT_BITS as u32) && n <= 1,
                ZombieKind::IrqHandler => aligned(ptr, HANDLER_BITS) && n <= HANDLER_SLOTS,
                ZombieKind::Job => aligned(ptr, JOB_BITS as u32) && n <= JOB_SLOTS + 1,
                ZombieKind::Device { bits } => {
                    (MIN_DMA_DEVICE_BITS..=MAX_DMA_DEVICE_BITS).contains(&bits)
                        && aligned(ptr, bits as u32)
                        && n <= DEVICE_SLOTS
                }
            },
        }
    }

    /// The kind identify reports.
    pub const fn kind(&self) -> Kind {
        match self {
            Cap::Null | Cap::Zombie { .. } => Kind::Null,
            Cap::Untyped { .. } => Kind::Untyped,
            Cap::CNode { .. } => Kind::CNode,
            Cap::Frame { .. } => Kind::Frame,
            Cap::AddressSpace { .. } => Kind::AddressSpace,
            Cap::Endpoint { .. } => Kind::Endpoint,
            Cap::Thread { .. } => Kind::Thread,
            Cap::SchedContext { .. } => Kind::SchedContext,
            Cap::SchedControl { .. } => Kind::SchedControl,
            Cap::Reply { .. } => Kind::Reply,
            Cap::Eventcount { .. } => Kind::Eventcount,
            Cap::WaitSet { .. } => Kind::WaitSet,
            Cap::MemoryObject { .. } => Kind::MemoryObject,
            Cap::Pager { .. } => Kind::Pager,
            Cap::DeviceMemory { .. } => Kind::DeviceMemory,
            Cap::IrqControl => Kind::IrqControl,
            Cap::IrqHandler { .. } => Kind::IrqHandler,
            Cap::ItsDevice { .. } => Kind::ItsDevice,
            Cap::Job { .. } => Kind::Job,
            Cap::JobMemory { .. } => Kind::JobMemory,
            Cap::LogRing { .. } => Kind::LogRing,
            Cap::BootFramebuffer { .. } => Kind::BootFramebuffer,
            Cap::DeviceControl { .. } => Kind::DeviceControl,
            Cap::Device { .. } => Kind::Device,
            Cap::Power => Kind::Power,
            // No lookup reaches one (module docs).
            Cap::ItsTable { .. } | Cap::SmmuTable { .. } => Kind::Null,
        }
    }

    /// The capability's rights. Untyped, CNode, scheduling-context and
    /// scheduling-control capabilities carry none, as in seL4, and nor does
    /// a zombie; nor do C13b's interrupt control, handler, ITS table and
    /// ITS device capabilities, C16's job-memory capability, whose kind
    /// fixes what it allows, C20a's device control, device and SMMU table
    /// capabilities, and C72's power capability.
    pub const fn rights(&self) -> Rights {
        match *self {
            Cap::Frame { rights, .. }
            | Cap::AddressSpace { rights, .. }
            | Cap::Endpoint { rights, .. }
            | Cap::Thread { rights, .. }
            | Cap::Reply { rights, .. }
            | Cap::Eventcount { rights, .. }
            | Cap::WaitSet { rights, .. }
            | Cap::MemoryObject { rights, .. }
            | Cap::Pager { rights, .. }
            | Cap::DeviceMemory { rights, .. }
            | Cap::Job { rights, .. }
            | Cap::LogRing { rights, .. }
            | Cap::BootFramebuffer { rights } => rights,
            _ => Rights::NONE,
        }
    }

    /// The same capability with its rights masked by `mask`. Kinds without
    /// rights are unchanged.
    pub const fn masked(self, mask: Rights) -> Cap {
        match self {
            Cap::Frame {
                base,
                size,
                device,
                rights,
                binding,
            } => Cap::Frame {
                base,
                size,
                device,
                rights: rights.mask(mask),
                binding,
            },
            Cap::AddressSpace { base, rights } => Cap::AddressSpace {
                base,
                rights: rights.mask(mask),
            },
            Cap::Endpoint {
                ptr,
                rights,
                badge,
                binding,
            } => Cap::Endpoint {
                ptr,
                rights: rights.mask(mask),
                badge,
                binding,
            },
            Cap::Thread { ptr, rights } => Cap::Thread {
                ptr,
                rights: rights.mask(mask),
            },
            Cap::Reply { ptr, rights } => Cap::Reply {
                ptr,
                rights: rights.mask(mask),
            },
            Cap::Eventcount {
                ptr,
                rights,
                binding,
                set_bits,
            } => Cap::Eventcount {
                ptr,
                rights: rights.mask(mask),
                binding,
                set_bits,
            },
            Cap::WaitSet { ptr, bits, rights } => Cap::WaitSet {
                ptr,
                bits,
                rights: rights.mask(mask),
            },
            Cap::MemoryObject {
                ptr,
                rights,
                binding,
                page,
            } => Cap::MemoryObject {
                ptr,
                rights: rights.mask(mask),
                binding,
                page,
            },
            Cap::Pager { ptr, rights } => Cap::Pager {
                ptr,
                rights: rights.mask(mask),
            },
            Cap::Job { ptr, rights } => Cap::Job {
                ptr,
                rights: rights.mask(mask),
            },
            Cap::LogRing { rights, badge } => Cap::LogRing {
                rights: rights.mask(mask),
                badge,
            },
            Cap::BootFramebuffer { rights } => Cap::BootFramebuffer {
                rights: rights.mask(mask),
            },
            Cap::DeviceMemory {
                base,
                bits,
                rights,
                non_cacheable,
                pages,
                binding,
            } => Cap::DeviceMemory {
                base,
                bits,
                rights: rights.mask(mask),
                non_cacheable,
                pages,
                binding,
            },
            other => other,
        }
    }

    pub const fn is_null(&self) -> bool {
        matches!(self, Cap::Null)
    }

    pub const fn is_zombie(&self) -> bool {
        matches!(self, Cap::Zombie { .. })
    }

    /// Whether the capability is a binding the kernel keeps: a thread's copy of its fault endpoint,
    /// timeout endpoint or scheduling context (C12), of its bound
    /// eventcount or its IPC buffer's frame (C14); a wait-set entry's copy
    /// of its eventcount (C14); a mapping record's copy of its memory
    /// object, a thread's copy of its IPC buffer's memory object, a memory
    /// object's copy of its pager's endpoint, or a read-through clone's
    /// copy of its root's capability (C15); a device's DMA mapping's copy of
    /// its memory object (C20a); a job's copy of its memory
    /// endpoint, and a job's untyped piece of every role (C16; [`Piece`]):
    /// a revoke of its giver, or of anything above, may delete it, and its
    /// unbind hook takes it out of its job and moves its accounts back.
    /// Deleting a binding, or making it a zombie, runs its unbind hook
    /// first.
    pub const fn is_binding(&self) -> bool {
        matches!(
            self,
            Cap::Frame {
                binding: Some(_),
                ..
            } | Cap::Endpoint {
                binding: Some(_),
                ..
            } | Cap::SchedContext {
                binding: Some(_),
                ..
            } | Cap::Eventcount {
                binding: Some(_),
                ..
            } | Cap::MemoryObject {
                binding: Some(_),
                ..
            } | Cap::DeviceMemory {
                binding: Some(_),
                ..
            } | Cap::Untyped { piece: Some(_), .. }
        )
    }

    /// The role of a job's untyped piece, if this is one's binding (C16;
    /// [`Piece`]).
    pub const fn piece_role(&self) -> Option<Piece> {
        match *self {
            Cap::Untyped { piece, .. } => piece,
            _ => None,
        }
    }

    /// Whether this is an object piece's binding: a reserved or a borrowed
    /// one, made from a giver of RAM (C16; [`Piece`]). Only such a binding
    /// is its giver's child, and moves pages to its job and back. A
    /// revocation deletes every piece's binding, a device piece's too, only
    /// after its descendants ([`crate::mdb::first_deletable_child`]).
    pub const fn is_object_piece(&self) -> bool {
        matches!(self.piece_role(), Some(Piece::Reserved | Piece::Borrowed))
    }

    /// The role of a copy the kernel keeps (module docs), if it is one.
    pub const fn binding(&self) -> Option<Binding> {
        match *self {
            Cap::Endpoint { binding, .. }
            | Cap::SchedContext { binding, .. }
            | Cap::Eventcount { binding, .. }
            | Cap::Frame { binding, .. }
            | Cap::MemoryObject { binding, .. }
            | Cap::DeviceMemory { binding, .. } => binding,
            _ => None,
        }
    }

    /// The same eventcount capability as a wait-set entry's copy, for a set
    /// of `2^set_bits` bytes, or `None` if it isn't an eventcount or the
    /// size is out of range (C14).
    pub const fn as_wait_set_entry(self, set_bits: u8) -> Option<Cap> {
        match self {
            Cap::Eventcount { ptr, rights, .. }
                if set_bits >= MIN_WAIT_SET_BITS && set_bits <= MAX_WAIT_SET_BITS =>
            {
                Some(Cap::Eventcount {
                    ptr,
                    rights,
                    binding: Some(Binding::WaitSetEntry),
                    set_bits,
                })
            }
            _ => None,
        }
    }

    /// The same capability as a thread's copy in role `role`, or `None` if
    /// the role doesn't fit its kind. Only an endpoint takes the endpoints'
    /// roles, only a scheduling context the context's, only an eventcount
    /// the bound eventcount's, and only a frame the IPC buffer's.
    /// A wait-set entry's role needs its set's size: see
    /// [`Cap::as_wait_set_entry`].
    pub const fn with_binding(self, role: Binding) -> Option<Cap> {
        match (self, role) {
            (Cap::Eventcount { ptr, rights, .. }, Binding::BoundEventcount) => {
                Some(Cap::Eventcount {
                    ptr,
                    rights,
                    binding: Some(role),
                    set_bits: 0,
                })
            }
            (
                Cap::Frame {
                    base,
                    size,
                    device,
                    rights,
                    ..
                },
                Binding::IpcBuffer,
            ) => Some(Cap::Frame {
                base,
                size,
                device,
                rights,
                binding: Some(role),
            }),
            (
                Cap::Endpoint {
                    ptr, rights, badge, ..
                },
                Binding::FaultEndpoint | Binding::TimeoutEndpoint,
            ) => Some(Cap::Endpoint {
                ptr,
                rights,
                badge,
                binding: Some(role),
            }),
            (Cap::SchedContext { ptr, bits, .. }, Binding::Context) => Some(Cap::SchedContext {
                ptr,
                bits,
                binding: Some(role),
            }),
            (
                Cap::Endpoint {
                    ptr, rights, badge, ..
                },
                Binding::PagerEndpoint | Binding::MemoryEndpoint,
            ) => Some(Cap::Endpoint {
                ptr,
                rights,
                badge,
                binding: Some(role),
            }),
            (Cap::MemoryObject { ptr, rights, .. }, Binding::Mapping | Binding::Dma) => {
                Some(Cap::MemoryObject {
                    ptr,
                    rights,
                    binding: Some(role),
                    page: 0,
                })
            }
            (
                Cap::DeviceMemory {
                    base,
                    bits,
                    rights,
                    non_cacheable,
                    pages,
                    ..
                },
                Binding::Mapping,
            ) => Some(Cap::DeviceMemory {
                base,
                bits,
                rights,
                non_cacheable,
                pages,
                binding: Some(role),
            }),
            _ => None,
        }
    }

    /// The same memory-object capability as a thread's copy of its IPC
    /// buffer's object, with the buffer's page `page`, or `None` if it isn't
    /// a memory object or the page is out of range (C15; K29). A device
    /// memory object never backs a buffer: the kernel writes into it.
    pub const fn as_ipc_buffer(self, page: u64) -> Option<Cap> {
        match self {
            Cap::MemoryObject { ptr, rights, .. } if page < MAX_OBJECT_PAGES => {
                Some(Cap::MemoryObject {
                    ptr,
                    rights,
                    binding: Some(Binding::IpcBuffer),
                    page,
                })
            }
            _ => None,
        }
    }

    /// The same memory-object capability as a read-through clone's copy of
    /// its root's, with the read right alone, or `None` if it isn't a
    /// memory object or lacks the read right (C15; K78). Unlike
    /// [`Cap::with_binding`], it changes the rights: the copy only ever
    /// reads through.
    pub const fn as_read_through(self) -> Option<Cap> {
        match self {
            Cap::MemoryObject { ptr, rights, .. } if rights.contains(Rights::READ) => {
                Some(Cap::MemoryObject {
                    ptr,
                    rights: rights.mask(Rights::READ),
                    binding: Some(Binding::ReadThrough),
                    page: 0,
                })
            }
            _ => None,
        }
    }

    /// A memory-object capability derived from a pager capability, with
    /// the pager capability's rights masked by `mask`: a derive only drops
    /// rights (C15; ADR 0049, rule 2; ADR 0057, rule 5). `None` for any
    /// other capability.
    pub const fn memory_object_of_pager(self, mask: Rights) -> Option<Cap> {
        match self {
            Cap::Pager { ptr, rights } => Some(Cap::MemoryObject {
                ptr,
                rights: rights.mask(mask),
                binding: None,
                page: 0,
            }),
            _ => None,
        }
    }

    /// A job-memory capability to the job of a job capability with the
    /// write right, or `None` for anything else (C16; kernel specification
    /// K53): the memory server's narrower capability, which only the job's
    /// manager may make.
    pub const fn job_memory_of(self) -> Option<Cap> {
        match self {
            Cap::Job { ptr, rights } if rights.contains(Rights::WRITE) => {
                Some(Cap::JobMemory { ptr })
            }
            _ => None,
        }
    }

    /// The job record an untyped capability's objects are charged to, 0 for
    /// the root job (C16; K04), or `None` if it isn't untyped memory.
    pub const fn untyped_job(&self) -> Option<u64> {
        match *self {
            Cap::Untyped { job, .. } => Some(job),
            _ => None,
        }
    }

    /// The same untyped capability with its watermark set to `watermark`,
    /// keeping its job and its piece role; any other capability unchanged.
    pub const fn with_watermark(self, watermark: u64) -> Cap {
        match self {
            Cap::Untyped {
                base,
                bits,
                device,
                job,
                piece,
                ..
            } => Cap::Untyped {
                base,
                bits,
                device,
                watermark,
                job,
                piece,
            },
            other => other,
        }
    }

    /// An object piece's untyped capability (C16; [`Piece`]): `2^bits`
    /// bytes at `base`, of the job whose record is at `job`, marked full so
    /// that only its process's child copy retypes. It is a full-size copy
    /// of its giver, for a reserved or borrowed piece, or the device
    /// capability itself, moved, for a device piece. `None` if the piece
    /// doesn't fit a job's: larger than [`MAX_JOB_PIECE_BITS`], misaligned,
    /// or with no job.
    pub fn piece(base: u64, bits: u8, job: u64, role: Piece) -> Option<Cap> {
        if bits > MAX_JOB_PIECE_BITS {
            return None;
        }
        let cap = Cap::Untyped {
            base,
            bits,
            device: matches!(role, Piece::Device),
            watermark: 1 << bits,
            job,
            piece: Some(role),
        };
        cap.is_valid().then_some(cap)
    }

    /// The memory the object occupies, `(base, size)`. A zombie's object
    /// still occupies its memory. `None` for the null capability.
    pub const fn object(&self) -> Option<(u64, u64)> {
        match *self {
            Cap::Null => None,
            Cap::Untyped { base, bits, .. } => Some((base, 1 << bits)),
            Cap::CNode { ptr, radix, .. } => Some((ptr, 1 << (radix as u32 + SLOT_BITS))),
            Cap::Frame { base, size, .. } => Some((base, size.bytes())),
            Cap::AddressSpace { base, .. } => Some((base, 1 << ADDRESS_SPACE_BITS)),
            Cap::Endpoint { ptr, .. } => Some((ptr, 1 << ENDPOINT_BITS)),
            Cap::Thread { ptr, .. } => Some((ptr, 1 << THREAD_BITS)),
            Cap::SchedContext { ptr, bits, .. } => Some((ptr, 1 << bits)),
            // Scheduling control names a core, not memory.
            Cap::SchedControl { .. } => None,
            Cap::Reply { ptr, .. } => Some((ptr, 1 << REPLY_BITS)),
            Cap::Eventcount { ptr, .. } => Some((ptr, 1 << EVENTCOUNT_BITS)),
            Cap::WaitSet { ptr, bits, .. } => Some((ptr, 1 << bits)),
            Cap::MemoryObject { ptr, .. } | Cap::Pager { ptr, .. } => {
                Some((ptr, 1 << MEMORY_OBJECT_BITS))
            }
            Cap::DeviceMemory { base, bits, .. } => Some((base, 1 << bits)),
            // Interrupt control names the interrupt controller, and the log
            // ring's capability the kernel's ring, not memory (C17a).
            // Device control names requester IDs (C20a), the boot
            // framebuffer's capability its state (C24), and power the machine
            // (C72).
            Cap::IrqControl
            | Cap::LogRing { .. }
            | Cap::DeviceControl { .. }
            | Cap::BootFramebuffer { .. }
            | Cap::Power => None,
            Cap::IrqHandler { ptr } => Some((ptr, 1 << HANDLER_BITS)),
            Cap::ItsTable { ptr, bits, .. }
            | Cap::ItsDevice { ptr, bits }
            | Cap::SmmuTable { ptr, bits, .. }
            | Cap::Device { ptr, bits } => Some((ptr, 1 << bits)),
            Cap::Job { ptr, .. } | Cap::JobMemory { ptr } => Some((ptr, 1 << JOB_BITS)),
            Cap::Zombie { kind, ptr, .. } => Some((
                ptr,
                match kind {
                    ZombieKind::CNode { radix } => 1 << (radix as u32 + SLOT_BITS),
                    ZombieKind::AddressSpace => 1 << ADDRESS_SPACE_BITS,
                    ZombieKind::Thread => 1 << THREAD_BITS,
                    ZombieKind::WaitSet { bits } => 1 << bits,
                    ZombieKind::Endpoint => 1 << ENDPOINT_BITS,
                    ZombieKind::Eventcount => 1 << EVENTCOUNT_BITS,
                    ZombieKind::MemoryObject => 1 << MEMORY_OBJECT_BITS,
                    ZombieKind::IrqHandler => 1 << HANDLER_BITS,
                    ZombieKind::Job => 1 << JOB_BITS,
                    ZombieKind::Device { bits } => 1 << bits,
                },
            )),
        }
    }

    /// Whether both capabilities name the same object, as seL4's
    /// `sameObjectAs`: the same kind at the same place and size, whatever
    /// their rights, badges, guards or roles. A zombie is never the same
    /// object as anything: it is always the last capability to its object.
    /// Two scheduling-control capabilities are the same object when they
    /// name the same core, and two interrupt control capabilities always
    /// are: there is one interrupt controller. So are two log-ring
    /// capabilities: there is one log ring (C17a), and one boot framebuffer
    /// (C24). Two power capabilities would be, but there is only one (C72).
    /// Two device-control
    /// capabilities are when their ranges are equal (C20a); one with a
    /// narrower range descends from the other all the same
    /// ([`crate::mdb::derives_from`]). A pager capability and a
    /// memory-object capability that name one record are one object, as
    /// seL4's `sameObjectAs` relates kinds (C15): its object is destroyed
    /// only when no capability of either kind is left. So are a job
    /// capability and a job-memory capability that name one record (C16).
    pub fn same_object(&self, other: &Cap) -> bool {
        if let (Cap::SchedControl { core: a }, Cap::SchedControl { core: b }) = (self, other) {
            return a == b;
        }
        if let (Cap::IrqControl, Cap::IrqControl) | (Cap::Power, Cap::Power) = (self, other) {
            return true;
        }
        if let (Cap::DeviceControl { .. }, Cap::DeviceControl { .. }) = (self, other) {
            return self == other;
        }
        // There is one log ring too (C17a).
        if let (Cap::LogRing { .. }, Cap::LogRing { .. }) = (self, other) {
            return true;
        }
        // And one boot framebuffer (C24).
        if let (Cap::BootFramebuffer { .. }, Cap::BootFramebuffer { .. }) = (self, other) {
            return true;
        }
        if let (
            Cap::MemoryObject { ptr: a, .. } | Cap::Pager { ptr: a, .. },
            Cap::MemoryObject { ptr: b, .. } | Cap::Pager { ptr: b, .. },
        ) = (self, other)
        {
            return a == b;
        }
        if let (
            Cap::Job { ptr: a, .. } | Cap::JobMemory { ptr: a },
            Cap::Job { ptr: b, .. } | Cap::JobMemory { ptr: b },
        ) = (self, other)
        {
            return a == b;
        }
        let same_kind = matches!(
            (self, other),
            (Cap::Untyped { .. }, Cap::Untyped { .. })
                | (Cap::CNode { .. }, Cap::CNode { .. })
                | (Cap::Frame { .. }, Cap::Frame { .. })
                | (Cap::AddressSpace { .. }, Cap::AddressSpace { .. })
                | (Cap::Endpoint { .. }, Cap::Endpoint { .. })
                | (Cap::Thread { .. }, Cap::Thread { .. })
                | (Cap::SchedContext { .. }, Cap::SchedContext { .. })
                | (Cap::Reply { .. }, Cap::Reply { .. })
                | (Cap::Eventcount { .. }, Cap::Eventcount { .. })
                | (Cap::WaitSet { .. }, Cap::WaitSet { .. })
                | (Cap::IrqHandler { .. }, Cap::IrqHandler { .. })
                | (Cap::ItsTable { .. }, Cap::ItsTable { .. })
                | (Cap::ItsDevice { .. }, Cap::ItsDevice { .. })
                | (Cap::SmmuTable { .. }, Cap::SmmuTable { .. })
                | (Cap::Device { .. }, Cap::Device { .. })
                | (Cap::DeviceMemory { .. }, Cap::DeviceMemory { .. })
        );
        same_kind && self.object() == other.object()
    }

    /// Whether the object has slots of its own: a CNode, an address space,
    /// a thread, a wait set, an interrupt handler (C13b), a memory object
    /// (C15), a job (C16) or a device (C20a).
    pub const fn has_slots(&self) -> bool {
        matches!(
            self,
            Cap::CNode { .. }
                | Cap::AddressSpace { .. }
                | Cap::Thread { .. }
                | Cap::WaitSet { .. }
                | Cap::IrqHandler { .. }
                | Cap::MemoryObject { .. }
                | Cap::Pager { .. }
                | Cap::Job { .. }
                | Cap::JobMemory { .. }
                | Cap::Device { .. }
        )
    }

    /// Whether this is one of the shared tables of the ITS (C13b; K40) or of
    /// the SMMUv3 (C20a; K85): hardware state, which a revocation steps past
    /// and leaves in place.
    pub const fn is_hardware_table(&self) -> bool {
        matches!(self, Cap::ItsTable { .. } | Cap::SmmuTable { .. })
    }

    /// Whether the object may have a queue of waiting threads: an endpoint
    /// or an eventcount (C14). Its last capability becomes a queue zombie,
    /// which releases one waiter per step.
    pub const fn has_queue(&self) -> bool {
        matches!(self, Cap::Endpoint { .. } | Cap::Eventcount { .. })
    }

    /// The zombie that finishes this capability's object when its last
    /// capability is deleted: for an object with slots, with every slot
    /// still to clear, and one more for an address space, a memory object
    /// or a job, which drain first ([`ZombieKind::drains_first`], C15 and
    /// C16); for
    /// an endpoint or an eventcount, a queue zombie with its waiters still
    /// to release (n = 1, C14). `None` for other kinds, whose objects
    /// finish at once: a device memory object has no record (C15).
    pub const fn zombie(&self) -> Option<Cap> {
        match *self {
            Cap::CNode { ptr, radix, .. } => Some(Cap::Zombie {
                kind: ZombieKind::CNode { radix },
                ptr,
                n: 1 << radix,
            }),
            Cap::AddressSpace { base, .. } => Some(Cap::Zombie {
                kind: ZombieKind::AddressSpace,
                ptr: base,
                n: RECORD_SLOTS + 1,
            }),
            Cap::MemoryObject { ptr, .. } | Cap::Pager { ptr, .. } => Some(Cap::Zombie {
                kind: ZombieKind::MemoryObject,
                ptr,
                n: MEMORY_OBJECT_SLOTS + 1,
            }),
            Cap::Thread { ptr, .. } => Some(Cap::Zombie {
                kind: ZombieKind::Thread,
                ptr,
                n: THREAD_SLOTS,
            }),
            Cap::WaitSet { ptr, bits, .. } => Some(Cap::Zombie {
                kind: ZombieKind::WaitSet { bits },
                ptr,
                n: wait_set_slots(bits),
            }),
            Cap::Endpoint { ptr, .. } => Some(Cap::Zombie {
                kind: ZombieKind::Endpoint,
                ptr,
                n: 1,
            }),
            Cap::Eventcount { ptr, .. } => Some(Cap::Zombie {
                kind: ZombieKind::Eventcount,
                ptr,
                n: 1,
            }),
            Cap::IrqHandler { ptr } => Some(Cap::Zombie {
                kind: ZombieKind::IrqHandler,
                ptr,
                n: HANDLER_SLOTS,
            }),
            Cap::Job { ptr, .. } | Cap::JobMemory { ptr } => Some(Cap::Zombie {
                kind: ZombieKind::Job,
                ptr,
                n: JOB_SLOTS + 1,
            }),
            Cap::Device { ptr, bits } => Some(Cap::Zombie {
                kind: ZombieKind::Device { bits },
                ptr,
                n: DEVICE_SLOTS,
            }),
            _ => None,
        }
    }
}

/// Whether a guard fits a CNode: a size of 0 to 63 bits, as seL4 on 64-bit
/// keeps it in six bits; the guard within that size; and the guard and the
/// radix together no more than 64 bits, so that one level never consumes
/// more than an address holds.
pub const fn guard_ok(radix: u8, guard_size: u8, guard: u64) -> bool {
    guard_size <= MAX_GUARD_BITS
        && guard_size as u32 + radix as u32 <= 64
        && guard & !mask(guard_size as u32) == 0
}

/// The slot array of an object with slots: where its slots start, and how
/// many there are. A CNode's array is the CNode. An address space's is its
/// record's one slot, the park slot ([`RECORD_SLOTS`]). A thread's is its first eight slots, of
/// which slot 0 is the park slot ([`THREAD_SLOTS`]). A wait set's is its
/// first half, of which slot 0 is the park slot ([`wait_set_slots`]). An
/// interrupt handler's is its entry's two slots, of which slot 0 is the
/// park slot and slot 1 holds its eventcount's copy ([`HANDLER_SLOTS`]). A
/// memory object's is its record's first two slots: slot 0 is the park
/// slot, slot 1 a pager-backed object's pager endpoint (C15). A job's is
/// its record's first ten slots ([`JOB_SLOTS`], C16). A device's is its
/// first 64 slots, of which slot 0 is the park slot ([`DEVICE_SLOTS`],
/// C20a). An endpoint
/// or an eventcount has none: its zombie is a queue zombie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotArray {
    pub base: u64,
    pub count: u64,
}

impl SlotArray {
    /// The array of a zombie's object, or `None` for a queue zombie, whose
    /// object has no slots: the deletion never reads an endpoint's or an
    /// eventcount's words as slots.
    pub const fn of(kind: ZombieKind, ptr: u64) -> Option<SlotArray> {
        match kind {
            ZombieKind::CNode { radix } => Some(SlotArray {
                base: ptr,
                count: 1 << radix,
            }),
            ZombieKind::AddressSpace => Some(SlotArray::of_address_space(ptr)),
            ZombieKind::Thread => Some(SlotArray::of_thread(ptr)),
            ZombieKind::WaitSet { bits } => Some(SlotArray::of_wait_set(ptr, bits)),
            ZombieKind::MemoryObject => Some(SlotArray::of_memory_object(ptr)),
            ZombieKind::IrqHandler => Some(SlotArray::of_handler(ptr)),
            ZombieKind::Job => Some(SlotArray::of_job(ptr)),
            ZombieKind::Device { .. } => Some(SlotArray::of_device(ptr)),
            ZombieKind::Endpoint | ZombieKind::Eventcount => None,
        }
    }

    /// The array of a job whose record is at `ptr` (C16).
    pub const fn of_job(ptr: u64) -> SlotArray {
        SlotArray {
            base: ptr,
            count: JOB_SLOTS,
        }
    }

    /// The array of a device at `ptr` (C20a).
    pub const fn of_device(ptr: u64) -> SlotArray {
        SlotArray {
            base: ptr,
            count: DEVICE_SLOTS,
        }
    }

    /// The array of a memory object at `ptr` (C15).
    pub const fn of_memory_object(ptr: u64) -> SlotArray {
        SlotArray {
            base: ptr,
            count: MEMORY_OBJECT_SLOTS,
        }
    }

    /// The array of a thread at `ptr`.
    pub const fn of_thread(ptr: u64) -> SlotArray {
        SlotArray {
            base: ptr,
            count: THREAD_SLOTS,
        }
    }

    /// The array of an address space at `base`.
    pub const fn of_address_space(base: u64) -> SlotArray {
        SlotArray {
            base: base + RECORD_OFFSET + RECORD_HEADER,
            count: RECORD_SLOTS,
        }
    }

    /// The array of a wait set of `2^bits` bytes at `ptr` (C14).
    pub const fn of_wait_set(ptr: u64, bits: u8) -> SlotArray {
        SlotArray {
            base: ptr,
            count: wait_set_slots(bits),
        }
    }

    /// The array of an interrupt handler whose entry is at `ptr` (C13b).
    pub const fn of_handler(ptr: u64) -> SlotArray {
        SlotArray {
            base: ptr,
            count: HANDLER_SLOTS,
        }
    }

    /// Slot `i`.
    pub const fn slot(&self, i: u64) -> crate::SlotRef {
        crate::SlotRef(self.base + (i << SLOT_BITS))
    }

    /// The park slot, slot 0: where deletion keeps a waiting zombie. It
    /// never holds a binding.
    pub const fn park(&self) -> crate::SlotRef {
        self.slot(0)
    }

    /// Whether `slot` is one of this array's.
    pub const fn contains(&self, slot: crate::SlotRef) -> bool {
        slot.0 >= self.base && slot.0 - self.base < self.count << SLOT_BITS
    }
}
