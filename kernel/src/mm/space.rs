// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! User address spaces: an ASID for each, and the TLB maintenance that
//! keeps them right (ADR 0048, rules 1, 3, 4 and 6; ADR 0052, rule 4;
//! kernel specification, "Address-space layout" and "Cross-core signals and
//! TLB maintenance").
//!
//! An address space is an 8 KiB object retyped from untyped memory: its
//! level-0 table, then a 4 KiB kernel record that holds its ASID word, its
//! job and its tree of mapping records (C15; `kvm::space`). Its other
//! tables come from its job, a page each (`kvm::fault`), so the kernel
//! makes none from memory of its own (ADR 0048, rule 1), and go back to it
//! when the space is destroyed.
//!
//! Since C15, memory objects map lazily: `kvm` makes every entry, through
//! `kmem::desc::user_leaf_with`, so every user mapping is PXN and
//! non-global, nothing is writable and executable, and the memory type
//! follows the object: RAM is normal write-back, the boot framebuffer
//! normal non-cacheable (`UserMem::NonCacheable`), and device memory
//! Device-nGnRE and never executable (rule 6). [`AddressSpace`] is the
//! kernel's view of an address-space capability, for its ASID. The kernel
//! lock guards the ASID allocator, and each core activates spaces under its
//! own index (C12).

use super::phys::{DirectMem, Window};
use super::{BootCell, arch};
#[cfg(aspis_test_build)]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicBool, Ordering};
use kmem::PAGE_SIZE;
use kmem::asid::AsidAllocator;
use kmem::desc::Half;
use kmem::table::Tables;
use kmem::user::{Access, UserError};

/// The core the kernel runs on, by its index in the core table.
fn core() -> usize {
    crate::sched::percore::index()
}

/// The node's ASID allocator (kernel specification, "Address-space
/// layout", "ASIDs"). [`init`] sets its width at boot.
static ASIDS: BootCell<AsidAllocator> = BootCell::new(AsidAllocator::new(16));

/// Set once [`init`] has run.
static INIT_DONE: AtomicBool = AtomicBool::new(false);

/// Sets the ASID width, from `ID_AA64MMFR0_EL1.ASIDBits`, by `mm::init`,
/// before any address space exists. It runs once: a second call would
/// restart the generations, so an old ASID word would look current again
/// while TLB entries under its number remain. So it panics instead.
pub fn init(asid_bits: u8) {
    assert!(
        !INIT_DONE.swap(true, Ordering::Relaxed),
        "the ASID allocator is set up twice"
    );
    with_asids(|a| a.init(asid_bits));
}

/// Runs `f` on the allocator. The `&mut` can't escape `f`, and nothing
/// that `f` is given can reach the allocator again. C12: under the kernel
/// lock.
fn with_asids<R>(f: impl FnOnce(&mut AsidAllocator) -> R) -> R {
    // SAFETY: under the kernel lock, with exceptions masked, and every use
    // of the allocator goes through this function, whose callers pass
    // closures that don't call it again.
    f(unsafe { ASIDS.get_mut() })
}

/// A user address space, named by the physical address of its object: the
/// level-0 table, then the kernel record. It is the kernel's view of an
/// address-space capability ([`crate::cap`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressSpace(u64);

/// The ASID word's offset in the object: the first word of the kernel
/// record, after the level-0 table.
const ASID_WORD: u64 = PAGE_SIZE;

impl AddressSpace {
    /// The address space whose object is at `pa`, as its capability names
    /// it. Retype made it from zeroed memory: its tables are empty, and it
    /// has no ASID until it is first activated.
    pub const fn from_object(pa: u64) -> AddressSpace {
        AddressSpace(pa)
    }

    /// The physical address of its level-0 table.
    pub fn root(&self) -> u64 {
        self.0
    }

    /// Its tables, read and written through the direct map.
    pub fn tables(&self) -> Tables<'static, DirectMem> {
        Tables::new(&DirectMem, self.0, Half::User)
    }

    fn word_va(&self) -> u64 {
        DirectMem.va(self.0 + ASID_WORD)
    }

    /// Its ASID word: generation and ASID, or 0 if it never had one.
    pub fn asid_word(&self) -> u64 {
        // SAFETY: the kernel record of an address space object, normal RAM
        // in the direct map, which only the kernel writes.
        unsafe { core::ptr::read_volatile(self.word_va() as *const u64) }
    }

    fn set_asid_word(&self, word: u64) {
        // SAFETY: as for `asid_word`.
        unsafe { core::ptr::write_volatile(self.word_va() as *mut u64, word) }
    }

    /// Translates user address `va` in software for `access`, as the kernel
    /// does before it reaches user memory (ADR 0048, rule 5).
    pub fn translate(&self, va: u64, access: Access) -> Result<u64, UserError> {
        kmem::user::translate(&DirectMem, self.0, va, access)
    }

    /// Makes this the active address space on this core: gives it an ASID,
    /// rolling the generation over if none is free, and points `TTBR0_EL1`
    /// at it (kernel specification, "Address-space layout", "ASIDs").
    pub fn activate(&self) {
        let mut word = self.asid_word();
        let a = with_asids(|a| a.activate(core(), self.0, &mut word));
        self.set_asid_word(word);
        if a.flush_all {
            // A new generation: no TLB may keep an entry under a number
            // that is now free.
            arch::flush_all();
        }
        // SAFETY: an address space's level-0 table, whose entries `kvm`'s
        // fault path stores, made visible with `DSB ISHST` before and after
        // (`VmStore::before_entries` and `entries_stored`, in
        // `crate::vm::store`).
        unsafe { arch::set_ttbr0(self.0, a.asid) };
    }

    /// Whether this is the active address space on this core.
    pub fn is_active(&self) -> bool {
        arch::ttbr0() & 0x0000_ffff_ffff_f000 == self.0
    }

    /// Retires the address space, when its zombie's drain has cleared every
    /// mapping and is about to free its tables (C15; `kvm::space`; kernel
    /// specification, "Derivation and revocation"): deactivates it if this
    /// core runs it, and releases its ASID with `TLBI ASIDE1IS`, so no walk
    /// cache keeps a table about to go back to its job. Its record goes
    /// back with its untyped piece's next reset.
    ///
    /// Every other core whose `TTBR0_EL1` holds it, running a thread in it
    /// or idling after one, deactivates it first, through a remote call
    /// (C12): no walker may read its tables once their memory can be reused.
    pub fn retire(self) {
        let me = core();
        let others = with_asids(|a| {
            (0..kmem::asid::MAX_CORES)
                .filter(|&k| k != me && a.active_space(k) == self.0)
                .fold(0u64, |m, k| m | 1 << k)
        });
        crate::smp::remote::drop_space(others, self.0);
        if self.is_active() {
            deactivate();
        }
        self.release();
    }

    /// Releases the address space's ASID, when the space is destroyed
    /// (kernel specification, "Address-space layout", "ASIDs"): `TLBI
    /// ASIDE1IS` with its number, whatever its generation, then `DSB ISH`
    /// and `ISB`. It must be active on no core.
    fn release(self) {
        assert!(!self.is_active(), "releasing the active address space");
        let word = self.asid_word();
        if let Some(asid) = with_asids(|a| a.release(self.0, word)) {
            arch::tlbi_aside1is(asid);
            arch::dsb_ish();
            arch::isb();
        }
        self.set_asid_word(0);
    }
}

/// How many times [`sync_icache_page`] has run, for the test that checks an
/// executable mapping runs it.
#[cfg(aspis_test_build)]
pub static ICACHE_SYNCS: AtomicU64 = AtomicU64::new(0);

/// Makes the instructions of the RAM page at `pa` coherent with the data
/// stores that wrote it, through the direct map, before it is mapped
/// executable (`kvm::fault`). It may hold another job's old code, cleared
/// since by data stores, or code the kernel wrote.
pub fn sync_icache_page(pa: u64) {
    #[cfg(aspis_test_build)]
    ICACHE_SYNCS.fetch_add(1, Ordering::Relaxed);
    // SAFETY: a RAM page, which the direct map covers as normal memory: an
    // anonymous object's frame or a boot object's kept page (`kvm` never
    // syncs device memory or memory outside the direct map).
    unsafe { arch::sync_icache(DirectMem.va(pa), PAGE_SIZE) };
}

/// Makes the instructions of `len` octets of RAM from `pa`, inside one
/// page, coherent with the data stores that wrote them, through the direct
/// map: a debugger's write (C70; `kvm::debug`), which a live executable
/// entry for the frame, in any mapping or address space, may then fetch.
pub fn sync_icache_range(pa: u64, len: u64) {
    #[cfg(aspis_test_build)]
    ICACHE_SYNCS.fetch_add(1, Ordering::Relaxed);
    // SAFETY: inside one RAM page, which the direct map covers as normal
    // memory: `kvm::debug` refuses device memory and memory outside the
    // direct map before it writes.
    unsafe { arch::sync_icache(DirectMem.va(pa), len) };
}

/// Leaves this core with no user address space: `TTBR0_EL1` holds the
/// empty table with ASID 0, which no walk can make a TLB entry from.
pub fn deactivate() {
    with_asids(|a| a.deactivate(core()));
    let empty = super::phys::kernel_pa(crate::entry::zero_table());
    // SAFETY: the empty table, with the reserved ASID 0.
    unsafe { arch::set_ttbr0(empty, 0) };
}

/// Starts a new ASID generation at once, and invalidates every TLB entry:
/// a test hook, since a real rollover needs 255 or 65,535 address spaces.
#[cfg(aspis_test_build)]
pub fn force_rollover() {
    with_asids(|a| a.rollover());
    arch::flush_all();
}

/// Whether `word` is of the current ASID generation, for tests.
#[cfg(aspis_test_build)]
pub fn is_current(word: u64) -> bool {
    with_asids(|a| a.is_current(word))
}
