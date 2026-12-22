// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's virtual-memory logic (C15): memory objects, mappings,
//! copy-on-write clones, the pager protocol and word waits (ADR 0057,
//! memory objects and the pager protocol; ADR 0056, faults and page-fetch
//! deadlines; ADR 0053, rule 6, word waits), and C16's memory requests
//! (ADR 0058, rules 6 and 7), kept apart from the kernel so that it can be
//! tested on the host.
//!
//! The mechanism is in `docs/design/kernel-specification.md`, sections
//! "Untyped memory and kernel records", "Memory objects and mappings",
//! "Copy-on-write clones", "The pager protocol", "Decommit", "Fault
//! delivery", "Waiting for a page" and "Word waits", with the answers C15
//! settles there (K02, K25, K34, K41 to K49, K52, K74, K76, K78, and its parts
//! of K07, K17, K20, K23, K29, K30). It follows seL4 17.0.0 where seL4 has
//! the mechanism (ADR 0047, rules 1 and 2), and the specification lists
//! where it departs: seL4 has frames, not memory objects or pagers. No
//! seL4 or Fuchsia source is copied.
//!
//! Nothing here touches hardware. The kernel runs this logic over physical
//! memory through [`PhysWords`], and its jobs' memory through
//! [`job::JobMem`]; the host tests run it over vectors. Hardware effects
//! (a page-table entry written, a TLB invalidation, a page copied) are the
//! store's ([`store::VmStore`]), so the host model can check them. The
//! crate is `no_std`, has no `unsafe`, allocates nothing, and never panics
//! on its input: every argument a user passes is checked by [`args`], with
//! checked arithmetic, before any effect, and before any lookup unless it
//! is a range inside an object, which needs the object's size.
//!
//! - [`args`]: every C15 call's arguments, checked first (kernel
//!   specification, "The kernel interface library").
//! - [`job`]: the job seam C16 fills: taking and returning pages, charges,
//!   the relations between jobs, and what a memory request needs of the
//!   paying job (kernel specification, "Job memory").
//! - [`slab`]: small kernel records in per-job slab pages (K02).
//! - [`index`]: a memory object's page index, a radix tree of 512-byte
//!   nodes.
//! - [`object`]: the memory object's record, and where its pages are held.
//! - [`store`]: the store the operations run over.
//! - [`space`]: an address space's job and its tree of mapping records,
//!   and its drain.
//! - [`mapping`]: Map, Unmap, the copy's unbind in steps, and listing
//!   (K41, K42).
//! - [`fault`]: the fault path, which maps one page a fault, and the fault
//!   attempt that arms a fault's fetch timeout.
//! - [`pager`]: the pager protocol: page requests, page waits, Supply,
//!   Fail, Read-ahead and Query (K43 to K45, K74), which `specs/Pager.tla`
//!   models.
//! - [`memreq`]: memory requests: a fault that finds no free page in its
//!   paying job waits on the job's one memory request, which the memory
//!   server answers (C16; K51, K54), which `specs/MemoryRequest.tla`
//!   models.
//! - [`range`]: long operations on a range of an object, Evict, Clean,
//!   Query with clearing, Decommit, the copy-on-write break and Clone's
//!   walks, and helping them first (K23, K45, K48).
//! - [`reader`]: a read-through clone's copy of its root's capability, and
//!   cutting the read-through when it goes (K78).
//! - [`share`]: share records, the frames snapshot clones share (K47).
//! - [`clone`]: copy-on-write clones, snapshots and read-through, and the
//!   copy-on-write break (K46, K47).
//! - [`destroy`]: tearing a memory object down, and killing its snapshot
//!   clones (K46).
//! - [`buffer`]: IPC buffers on memory objects (K29).
//! - [`dma`]: device objects and their DMA mappings (C20a; K86).
//! - [`hooks`]: what `kcap`'s deletion does to C15's kinds and bindings.
//! - [`list`]: the unordered lists records keep.
//! - [`wordwait`]: waits on words in user memory, keyed by memory object
//!   and offset, in a table the kernel takes at boot (K25, K34).
//! - [`debug`]: a debugger's reads and writes of an address space's
//!   memory (C70; K69, K71), beside the fault path's touch.
//! - [`check`]: the invariants the tests check after every step.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

pub mod args;
pub mod buffer;
pub mod check;
pub mod clone;
pub mod debug;
pub mod destroy;
pub mod dma;
pub mod fault;
pub mod hooks;
pub mod index;
pub mod job;
pub mod list;
pub mod mapping;
pub mod memreq;
pub mod object;
pub mod pager;
pub mod range;
pub mod reader;
pub mod share;
pub mod slab;
pub mod space;
pub mod store;
pub mod wordwait;

pub use kipc::msg::Status;

/// A job, by its record's physical address (C16's job object). [`Job::NONE`] is no job: a boot memory
/// object's, which counts as every job's ancestor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Job(pub u64);

impl Job {
    /// No job: a boot object's.
    pub const NONE: Job = Job(0);
}

/// A memory object, by its 512-byte record's physical address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Obj(pub u64);

/// A mapping record: 128 bytes in a slab page of its address space's job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Map(pub u64);

/// A pending-page record: 128 bytes in a slab page of its object's job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pend(pub u64);

/// A share record: 32 bytes in a slab page of its frame's job (K47).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Share(pub u64);

/// The memory kernel records live in, in 8-byte words, reached by physical
/// address: the direct map in the kernel, vectors on the host. Every
/// address is a word's, aligned to 8, in RAM a job paid for or the kernel
/// took at boot. The kernel's accesses are volatile, under the kernel lock.
pub trait PhysWords {
    /// The word at `pa`.
    fn read(&self, pa: u64) -> u64;
    /// Writes the word at `pa`.
    fn write(&mut self, pa: u64, v: u64);
}

/// The page size, 4 KiB (ADR 0048, rule 3).
pub const PAGE_SIZE: u64 = kmem::PAGE_SIZE;
/// The most pages a memory object holds: 2^36, six levels of its page
/// index.
pub const MAX_PAGES: u64 = kcap::cap::MAX_OBJECT_PAGES;
/// The most pages one Supply, Fail, Read-ahead or Query names: a page
/// request's most suggested, and the width of the masks they return
/// (kernel specification, "The pager protocol").
pub const MAX_PAGER_PAGES: u64 = 64;
/// The largest fetch timeout, in counts of the virtual count: 2^62, so the
/// count, below 2^63 for 290 years at 1 GHz, plus a timeout never
/// overflows (K52).
pub const MAX_TIMEOUT: u64 = 1 << 62;
/// The top of the user half: addresses are below 2^48.
pub const USER_TOP: u64 = kmem::layout::USER_TOP;
