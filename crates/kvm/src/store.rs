// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The store the memory operations run over: the records, as the kernel
//! keeps them in RAM through its direct map and the host tests in vectors,
//! the jobs' memory, as [`JobMem`] gives it, and the hardware effects of a
//! change to an address space (crate docs).
//!
//! [`Records`] is what the small-record and page-index code needs: words
//! of physical memory and the jobs' pages. [`VmStore`] adds what the
//! operations need: the capability slots and the deletion hooks of `kcap`,
//! for the copies mapping records and IPC buffers keep (ADR 0049, rule 4);
//! the translation tables, through `kmem`; and the effects the kernel
//! issues and the host model records: a frame's contents made visible
//! before an entry maps it, an entry made visible, a TLB entry
//! invalidated, an instruction cache synchronized, an address space dropped
//! from every core (kernel specification, "Cross-core signals and TLB
//! maintenance").
//!
//! The capability slots, the hooks and the tables are reached through
//! handles of their own ([`VmStore::slots`], [`VmStore::hooks`],
//! [`VmStore::tables`]), since their traits name methods `read` and `write`
//! as [`PhysWords`] does: the kernel's handles are its zero-sized views of
//! the direct map; the host's share the model's state.

use crate::PhysWords;
use crate::job::JobMem;

/// Words of physical memory and the jobs' pages: what [`crate::slab`] and
/// [`crate::index`] need.
pub trait Records: PhysWords + JobMem {}

impl<T: PhysWords + JobMem> Records for T {}

/// The records, the jobs' memory, the capability slots, the tables and the
/// hardware effects, together (module docs).
pub trait VmStore: Records {
    /// Capability slots, as `kcap` reads and writes them.
    type Slots: kcap::slot::Mem;
    /// What deleting a binding or an object's last capability does: the
    /// kernel's hooks, which call back into this crate for C15's kinds
    /// ([`crate::hooks`]).
    type Hooks: kcap::delete::Hooks;
    /// Translation tables, as `kmem` walks and writes them.
    type Tables: kmem::table::PhysMem;

    /// A view of the capability slots.
    fn slots(&self) -> Self::Slots;
    /// The deletion hooks.
    fn hooks(&self) -> Self::Hooks;
    /// A view of the translation tables.
    fn tables(&self) -> Self::Tables;

    /// A new entry, and any table it needs, is about to be stored in an
    /// address space's tables: `DSB ISHST`, so the stores that filled the
    /// frame it maps (a zero fill, the pool's link word cleared, a copy) and
    /// the zeroes of a new table are visible to every observer before the
    /// entry is. Arm orders stores to different addresses only through a
    /// barrier (kernel specification, "Cross-core signals and TLB
    /// maintenance").
    fn before_entries(&mut self);

    /// New entries were stored in an address space's tables: `DSB ISHST`,
    /// then `ISB`, so every walker sees them before the access is retried.
    fn entries_stored(&mut self);

    /// The entry for the page at `va` of the address space `space` was
    /// cleared or changed: `DSB ISHST`, `TLBI VAE1IS` with the space's ASID
    /// if it has one, `DSB ISH`, `ISB` (ADR 0052, rule 4).
    fn invalidate(&mut self, space: u64, va: u64);

    /// The entries for the pages at `addresses`, at most
    /// [`crate::dma::UNBIND_PAGES`], were cleared in the tables of the device
    /// whose ASID is `asid`, whose stream still translates (C20a; ADR 0075,
    /// rule 2): `DSB`, a `CMD_TLBI_NH_VA` for each, `CMD_SYNC`, and a wait
    /// for the SMMU to finish it. It returns only once no access of the
    /// device can use those entries and the accesses that did have landed,
    /// since the pages are unpinned next.
    fn dma_invalidate(&mut self, asid: u16, addresses: &[u64]);

    /// The RAM page at `pa` is about to be mapped executable: its
    /// instructions are made coherent with the data stores that wrote it,
    /// through the direct map.
    fn sync_icache(&mut self, pa: u64);

    /// A debugger's write changed `len` octets of RAM from `pa`, inside one
    /// page: their instructions are made coherent with the stores, through
    /// the direct map, whatever maps them (C70; kernel specification,
    /// "Debugger access to threads and memory").
    fn sync_icache_range(&mut self, pa: u64, len: u64);

    /// Copies `out.len()` octets of RAM from `pa`, inside one page, through
    /// the direct map, octet by octet: a debugger's read, which a user
    /// thread's stores may race with ([`crate::debug`]).
    fn read_octets(&self, pa: u64, out: &mut [u8]);

    /// Writes `data` to RAM at `pa`, inside one page, through the direct
    /// map, octet by octet, so no octet beside them is written back: a
    /// debugger's write ([`crate::debug`]).
    fn write_octets(&mut self, pa: u64, data: &[u8]);

    /// The address space `space` has no mapping left and is about to free
    /// its tables: it is dropped on every core that holds it in
    /// `TTBR0_EL1`, and its ASID is released with `TLBI ASIDE1IS`, so no
    /// walk cache keeps a table about to be reused.
    fn retire_space(&mut self, space: u64);

    /// The virtual count now (ADR 0051, rule 5).
    fn now(&self) -> u64;

    /// The head of the list of mapping records whose copy is gone, waiting
    /// for their slot to empty before they are freed ([`crate::mapping`]).
    fn reap_head(&self) -> u64;

    /// Sets the head of that list.
    fn set_reap_head(&mut self, pa: u64);

    /// The slot that holds the original capability to the kernel interface
    /// library's object, which no lookup reaches: the parent of every
    /// executable library mapping's copy, so no revocation a process can
    /// make removes that mapping (ADR 0059, rule 3; ADR 0049, rule 4;
    /// [`crate::mapping::map`]). The kernel's is its originals slot 21.
    /// `None` refuses every executable map of the library.
    fn library_original(&self) -> Option<kcap::SlotRef>;

    // The pager protocol's effects ([`crate::pager`]): the thread's wait,
    // the endpoint's queue and the core's work list are the kernel's
    // (`ksched::donation`, `kipc::endpoint`); the host model records them.

    /// The thread at `t`, running, starts a page wait with `deadline`, a
    /// value of the virtual count: a wait the kernel keeps, donation's
    /// `Other`, on its core's deadline tree (ADR 0056, rule 4).
    fn begin_page_wait(&mut self, t: u64, deadline: u64);

    /// The thread at `t`, waiting on a page or on memory, carries its page
    /// request or its job's memory request: it is queued on the endpoint
    /// whose copy `ep` is, the pager's or the paying job's memory
    /// endpoint, as a sender that donates nothing, or delivered at once to
    /// a waiting receiver (ADR 0057, rule 6; ADR 0058, rule 6). A delivery
    /// calls [`crate::pager::received`] or [`crate::memreq::received`]
    /// back, as the thread's wait says.
    fn send_request(&mut self, t: u64, ep: &kcap::cap::Cap);

    /// The thread at `t` no longer carries its request: it leaves the
    /// endpoint's queue. Its wait goes on.
    fn withdraw_request(&mut self, t: u64);

    /// The page wait of the thread at `t` ends as `end` says: it repeats
    /// its access, or takes the fault its page-wait record describes
    /// ([`crate::pager::details`]). It is out of every record already.
    fn end_page_wait(&mut self, t: u64, end: crate::pager::WaitEnd);

    /// Puts the decided pending-page record `p` on this core's work list,
    /// which resumes or faults its waiters one per unit (K24, K74). Called
    /// only when it is on none ([`crate::pager::wlinks`]).
    fn queue_pending(&mut self, p: crate::Pend);

    /// Takes `p` off the work list it is on.
    fn unqueue_pending(&mut self, p: crate::Pend);

    // Memory requests' effects ([`crate::memreq`]; C16, K51): the memory
    // wait is the kernel's, as a page wait is.

    /// The thread at `t`, running, starts a memory wait with `deadline`,
    /// its fault attempt's: a wait the kernel keeps, donation's `Other`,
    /// on its core's deadline tree (ADR 0056, rule 4).
    fn begin_memory_wait(&mut self, t: u64, deadline: u64);

    /// The memory wait of the thread at `t` ends as `end` says: it repeats
    /// its access, or takes a memory fault whose details its wait state
    /// holds ([`crate::memreq::details`]). It is out of its record already.
    fn end_memory_wait(&mut self, t: u64, end: crate::memreq::End);

    /// Puts the decided memory-request record at `rec` on this core's work
    /// list, which ends its waiters' waits one per unit. Called only when
    /// it is on none ([`crate::memreq::wlinks`]).
    fn queue_memory(&mut self, rec: u64);

    /// Takes the record at `rec` off the work list it is on.
    fn unqueue_memory(&mut self, rec: u64);

    /// Copies the 4 KiB page at `src` into the one at `dst`, both RAM,
    /// through the direct map (kernel specification K43; a copy-on-write
    /// break, K47).
    fn copy_page(&mut self, dst: u64, src: u64);

    /// The IPC buffer of the thread at `tcb` was unregistered in place, by
    /// the kill of the clone it was in ([`crate::buffer::unregister`]): the
    /// kernel stops reaching its page, and the thread's messages are cut to
    /// their register words until it registers another.
    fn buffer_unregistered(&mut self, tcb: u64);

    // Word waits' effects ([`crate::wordwait`]): the table is the kernel's,
    // taken at boot (K34), and the thread's wait is donation's.

    /// The address of bucket `i`'s root word, below
    /// [`crate::wordwait::BUCKETS`], in the word-wait table the kernel took
    /// at boot.
    fn word_bucket(&self, i: u64) -> u64;

    /// The next word-wait arrival number, from one counter that never
    /// wraps.
    fn next_arrival(&mut self) -> u64;

    /// The thread at `t`, running, starts its word wait: a system call's
    /// wait the kernel keeps, donation's `Other`; the kernel inserts its
    /// deadline after.
    fn begin_word_wait(&mut self, t: u64);

    /// The word wait of the thread at `t` ends as `end` says: "ok" for a
    /// Wake, "object destroyed" for its object's teardown. It is out of its
    /// tree already.
    fn end_word_wait(&mut self, t: u64, end: crate::wordwait::WordEnd);
}
