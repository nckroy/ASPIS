// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The store `kvm` runs over in the kernel (`kvm::store::VmStore`).
//!
//! Records are reached through the direct map, a word at a time with
//! volatile accesses, under the kernel lock: memory objects' records and
//! address spaces' records are retyped from RAM untyped memory, slab pages
//! and frames come from the paying job's free pages in the node's store
//! ([`super::pool`], `crate::job`), jobs' memory-request records are in
//! their job objects, threads'
//! kept bytes are in threads, and the boot memory objects' records are
//! boot pages, as is the word-wait table. All of that is usable RAM, which
//! the direct map covers read-write, and `kvm` reads and writes it.
//!
//! `kvm` also reads, and never writes, the pages of the contiguous boot
//! objects inside the direct map (`crate::mm::kernel_map`): a word wait's
//! word, a Supply's source, and the page a copy-on-write break of a
//! read-through clone of one copies. The immutable ones, the initial
//! image, the device tree, the boot information and the library, are
//! kept ranges the direct map covers read-only, and nothing writes them.
//! The mutable ones, the root server's image and its start area (C17b),
//! the direct map covers read-write, and the root server's threads write
//! them, as the kernel's IPC delivery writes the start area's IPC buffer;
//! they can't be cloned (`kvm::clone`). Either way a read is an aligned
//! volatile word read of memory the direct map covers. It never touches
//! the seed's page, the framebuffer or device memory, which lie outside
//! the direct map: `kvm::clone`, `kvm::pager`, `kvm::wordwait` and
//! `kvm::buffer` refuse them with "not RAM" first.

use crate::cap::{DirectSlots, KernelHooks};
use crate::mm::arch;
use crate::mm::phys::{DirectMem, Window};
use crate::mm::space::AddressSpace;
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::cap::Cap;
use kvm::job::{Charges, Class, JobMem, Use};
use kvm::{Job, PhysWords};

/// The kernel's store: a view of the direct map, the jobs and the
/// hardware.
#[derive(Clone, Copy, Debug, Default)]
pub struct KStore;

/// The head of the list of dead mapping records waiting for their slots to
/// empty (`kvm::mapping`). Under the kernel lock.
static REAP: AtomicU64 = AtomicU64::new(0);

impl PhysWords for KStore {
    fn read(&self, pa: u64) -> u64 {
        // SAFETY: a word of a kernel record, a slab page, a frame from the
        // pool, a thread or an address space, usable RAM the direct map
        // covers; or a word of a contiguous boot object inside the direct
        // map, which covers it read-only if the object is immutable and
        // read-write if it is mutable, and which `kvm` only reads. Either
        // way, an aligned volatile read of 8 octets the direct map covers,
        // under the kernel lock; a user thread's concurrent write to a
        // mutable one gives an old or new word, never a fault (module
        // docs).
        unsafe { core::ptr::read_volatile(DirectMem.va(pa) as *const u64) }
    }

    fn write(&mut self, pa: u64, v: u64) {
        // SAFETY: as for `read`, but never a boot object's page: `kvm`
        // writes only usable RAM, which the direct map covers read-write.
        unsafe { core::ptr::write_volatile(DirectMem.va(pa) as *mut u64, v) }
    }
}

impl JobMem for KStore {
    fn take_page(&mut self, job: Job, usage: Use) -> Option<u64> {
        super::pool::take(job, usage)
    }

    fn give_page(&mut self, job: Job, usage: Use, pa: u64) {
        super::pool::give(job, usage, pa)
    }

    fn charged(&self, job: Job) -> Charges {
        super::pool::charged(job)
    }

    fn partial(&self, job: Job, class: Class) -> u64 {
        super::pool::partial(job, class)
    }

    fn set_partial(&mut self, job: Job, class: Class, pa: u64) {
        super::pool::set_partial(job, class, pa)
    }

    // C16's jobs (`crate::job`): an untyped capability names its job, a
    // thread joined its job at its retype, and the relations walk the job
    // tree, at most 32 steps.

    fn job_of_untyped(&self, cap: &Cap) -> Job {
        Job(crate::job::of_untyped(cap).0)
    }

    fn job_of_thread(&self, tcb: u64) -> Job {
        Job(crate::job::of_thread(tcb).0)
    }

    fn same_or_descendant(&self, job: Job, ancestor: Job) -> bool {
        crate::job::same_or_descendant(kjob::Job(job.0), kjob::Job(ancestor.0))
    }

    // Memory requests (`kvm::memreq`; K51): each job's record is 128 bytes
    // of its object, and its memory endpoint's copy is its slot 1. A boot
    // object's job, `Job::NONE`, sends none.

    fn request_record(&self, job: Job) -> Option<u64> {
        (job != Job::NONE).then_some(job.0 + kjob::object::REQUEST)
    }

    fn memory_endpoint(&self, job: Job) -> Option<kcap::SlotRef> {
        if job == Job::NONE {
            return None;
        }
        let s = kcap::SlotRef(job.0).offset(kcap::cap::JOB_MEMORY_ENDPOINT_SLOT);
        (!kcap::slot::is_empty(&DirectSlots, s)).then_some(s)
    }

    fn dying(&self, job: Job) -> bool {
        crate::job::dying(kjob::Job(job.0))
    }

    fn limit_info(&self, job: Job, pages: u64) -> Option<(Job, u8)> {
        if job == Job::NONE {
            return None;
        }
        kjob::accounts::limit_info(&crate::job::KJobs, kjob::Job(job.0), pages)
            .map(|(j, up)| (Job(j.0), up))
    }
}

impl kvm::store::VmStore for KStore {
    type Slots = DirectSlots;
    type Hooks = KernelHooks;
    type Tables = DirectMem;

    fn slots(&self) -> DirectSlots {
        DirectSlots
    }

    fn hooks(&self) -> KernelHooks {
        KernelHooks
    }

    fn tables(&self) -> DirectMem {
        DirectMem
    }

    fn before_entries(&mut self) {
        arch::dsb_ishst();
    }

    fn entries_stored(&mut self) {
        arch::dsb_ishst();
        arch::isb();
    }

    fn invalidate(&mut self, space: u64, va: u64) {
        // The ASID in the space's word, whatever its generation: a space
        // that ran on another core across a rollover may still have
        // entries under it. A space that never had one has none cached.
        let asid = kmem::asid::asid_of(AddressSpace::from_object(space).asid_word());
        arch::dsb_ishst();
        if let Some(asid) = asid {
            arch::tlbi_vae1is(asid, va);
        }
        arch::dsb_ish();
        arch::isb();
    }

    fn dma_invalidate(&mut self, asid: u16, addresses: &[u64]) {
        crate::smmu::device::invalidate(asid, addresses);
    }

    fn sync_icache(&mut self, pa: u64) {
        crate::mm::space::sync_icache_page(pa);
    }

    fn sync_icache_range(&mut self, pa: u64, len: u64) {
        crate::mm::space::sync_icache_range(pa, len);
    }

    fn read_octets(&self, pa: u64, out: &mut [u8]) {
        debug_assert!(
            in_one_page(pa, out.len()),
            "{} octets at {pa:#x}",
            out.len()
        );
        let va = DirectMem.va(pa) as *const u8;
        for (i, o) in out.iter_mut().enumerate() {
            // SAFETY: inside one RAM page of the direct map, mapped normal
            // and read-write: a resident page of an object `kvm::debug`
            // found through a mapping, never device memory or a page outside
            // the direct map (it refuses those "not RAM"). A user thread may
            // store to the page meanwhile, from another core: each octet is
            // read once, volatile, so the copy is of octets as some store
            // left them, never a torn read the compiler made up.
            *o = unsafe { core::ptr::read_volatile(va.add(i)) };
        }
    }

    fn write_octets(&mut self, pa: u64, data: &[u8]) {
        debug_assert!(
            in_one_page(pa, data.len()),
            "{} octets at {pa:#x}",
            data.len()
        );
        let va = DirectMem.va(pa) as *mut u8;
        for (i, &d) in data.iter().enumerate() {
            // SAFETY: as `read_octets`'s, and the page is the written
            // object's own, or a contiguous object's, which `kvm::debug`
            // checked the write right for. Octet stores write no octet
            // beside them, so a user thread's stores to its neighbors from
            // another core are never undone by a read-modify-write.
            unsafe { core::ptr::write_volatile(va.add(i), d) };
        }
    }

    fn retire_space(&mut self, space: u64) {
        AddressSpace::from_object(space).retire();
    }

    fn now(&self) -> u64 {
        crate::timer::now()
    }

    fn reap_head(&self) -> u64 {
        REAP.load(Ordering::Relaxed)
    }

    fn set_reap_head(&mut self, pa: u64) {
        REAP.store(pa, Ordering::Relaxed);
    }

    fn library_original(&self) -> Option<kcap::SlotRef> {
        // The originals page, which no lookup reaches (C17a;
        // `crate::library`).
        Some(crate::cap::boot::original(
            crate::cap::boot::ORIGINAL_LIBRARY,
        ))
    }

    // The pager protocol's effects (`super::pager`).

    fn begin_page_wait(&mut self, t: u64, deadline: u64) {
        super::pager::begin_wait(crate::sched::object::Tcb(t), deadline);
    }

    fn send_request(&mut self, t: u64, ep: &Cap) {
        super::pager::send(crate::sched::object::Tcb(t), ep);
    }

    fn withdraw_request(&mut self, t: u64) {
        super::pager::withdraw(crate::sched::object::Tcb(t));
    }

    fn end_page_wait(&mut self, t: u64, end: kvm::pager::WaitEnd) {
        super::pager::end_wait(crate::sched::object::Tcb(t), end);
    }

    fn queue_pending(&mut self, p: kvm::Pend) {
        super::pager::queue(p);
    }

    fn unqueue_pending(&mut self, p: kvm::Pend) {
        super::pager::unqueue(p);
    }

    // Memory requests' effects (`crate::job::memreq`; C16).

    fn begin_memory_wait(&mut self, t: u64, deadline: u64) {
        crate::job::memreq::begin_wait(crate::sched::object::Tcb(t), deadline);
    }

    fn end_memory_wait(&mut self, t: u64, end: kvm::memreq::End) {
        crate::job::memreq::end_wait(crate::sched::object::Tcb(t), end);
    }

    fn queue_memory(&mut self, rec: u64) {
        crate::job::memreq::queue(rec);
    }

    fn unqueue_memory(&mut self, rec: u64) {
        crate::job::memreq::unqueue(rec);
    }

    fn copy_page(&mut self, dst: u64, src: u64) {
        let (d, s) = (DirectMem.va(dst), DirectMem.va(src));
        // SAFETY: two distinct 4 KiB pages in the direct map. `dst` is a
        // frame from the pool, usable RAM, which no entry maps: a pending
        // page's frame, or a copy-on-write break's new frame. `src` is a
        // resident page of the pager's own object, found through its mapping
        // records (K43), or the shared or read-through frame a break copies,
        // which no writable entry maps (K47); either may be a page of a
        // contiguous boot object inside the direct map, which `kvm` only
        // reads, and which only a mutable one's user threads may write
        // meanwhile (module docs). Other threads may
        // write a Supply's source meanwhile; the copy is then of a page
        // mid-write, the pager's own doing.
        unsafe {
            core::ptr::copy_nonoverlapping(s as *const u8, d as *mut u8, kmem::PAGE_SIZE as usize)
        };
    }

    fn buffer_unregistered(&mut self, tcb: u64) {
        // The kill of the clone the buffer was in (`kvm::buffer::unregister`):
        // messages are cut to their register words until another is
        // registered, as deleting the copy in slot 7 would do.
        crate::ipc::object::with_ipc(crate::sched::object::Tcb(tcb), |s| {
            s.buf_va = 0;
            s.buf_pa = 0;
        });
    }

    // Word waits' effects (`super::word`).

    fn word_bucket(&self, i: u64) -> u64 {
        super::word::bucket(i)
    }

    fn next_arrival(&mut self) -> u64 {
        super::word::next_arrival()
    }

    fn begin_word_wait(&mut self, t: u64) {
        super::word::begin(crate::sched::object::Tcb(t));
    }

    fn end_word_wait(&mut self, t: u64, end: kvm::wordwait::WordEnd) {
        super::word::end(crate::sched::object::Tcb(t), end);
    }
}

/// Whether `len` octets from `pa`, at least one, lie in one page.
const fn in_one_page(pa: u64, len: usize) -> bool {
    len > 0 && pa / kmem::PAGE_SIZE == (pa + len as u64 - 1) / kmem::PAGE_SIZE
}
