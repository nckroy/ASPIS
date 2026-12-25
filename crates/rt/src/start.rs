// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A program's start (ADR 0060, rule 4; kernel specification K65).
//!
//! The creator starts the main thread at the program's entry point with
//! the startup block's address in `x0`, its stack pointer at the stack's
//! top, and `TPIDR_EL0` 0. [`entry!`](crate::entry) gives the program its
//! `_start`, which clears the frame pointer and link register, keeps `x0`
//! and branches to [`run`]. `run`:
//!
//! 1. copies the block's page once, with volatile reads, into a buffer on
//!    the stack, and decodes the copy with `aspis_startup_block`'s
//!    canonical decoder, so the runtime parses nothing itself and the
//!    creator's page is read once (ADR 0068, rule 2);
//! 2. checks that the thread control block's word 8, at MAIN_THREAD's
//!    thread pointer, holds MAIN_THREAD's IPC buffer, which the creator
//!    wrote, and only then sets `TPIDR_EL0` to that thread pointer, before
//!    any call reads the buffer (kernel specification, "Names, errors and
//!    the runtime");
//! 3. installs the library from LIBRARY ([`crate::library::install`]),
//!    records the root CNode from SELF ([`crate::cspace::install_root`]),
//!    records the ID record's and the request-ID prefix's places in the
//!    mapped block ([`crate::id`]),
//!    and makes the slot and untyped allocators ([`prepare`]);
//! 4. calls the program's `main` with them, and exits with its status
//!    ([`crate::exit`]).
//!
//! Steps 1 to 3 after the copy are [`startup`], over the target's effects
//! ([`Effects`]), so host tests run every branch of it. A failure before
//! `main` exits with [`START_FAILED`](crate::exit::START_FAILED) and
//! [`Failure::code`] in `x1`. The runtime never reads the ID or the
//! request-ID prefix from its copy: the manager may write them later
//! (K67).
//!
//! **The main stack.** The start needs about 8 KiB of the main stack
//! before `main` runs: the block's copy, one page, and the decoded block
//! and slot allocator. The untyped pool holds up to 2048 pieces of 16
//! octets, 32 KiB, so it isn't on the stack: [`run`] keeps it in a static,
//! zero until the start fills it, whose pages are touched only as far as
//! the pieces reach. A program whose `PT_GNU_STACK` asks for less than
//! its start and `main` need faults on its stack's guard (kernel
//! specification K65, "The default layout").

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use aspis_interfaces::aspis::kernel::cnode::v1 as cnode;
use aspis_startup_block::{Block, MAX_PIECES, Prefix, Systype, layout};

use crate::cspace::{self, RecordError};
use crate::kernel::{AddressSpace, CNode, Endpoint};
use crate::library::InstallError;
use crate::slots::{CSlot, Slots};
use crate::untyped::Pool;
use crate::window::Area;

/// The startup block's page.
pub const PAGE: usize = aspis_startup_block::PAGE;

/// The addresses that [`Start::area`] gives: 96 TiB between the programs'
/// and the library's.
pub const FREE: core::ops::Range<u64> = 0x1000_0000_0000..0x7000_0000_0000;

// The default layout has nothing there: every program ends below it, and
// the library, the environment and the start area lie above.
const _: () = assert!(layout::PROGRAM_BASE + layout::MAX_PROGRAM_SPAN <= FREE.start);
const _: () = assert!(FREE.end <= layout::LIBRARY_BASE);
const _: () = assert!(layout::LIBRARY_BASE < layout::ENVIRONMENT_BASE);
const _: () = assert!(layout::ENVIRONMENT_BASE < layout::START_TOP - layout::MAX_STACK);

/// What a program's `main` gets: the decoded startup block, and the
/// process's free slots and untyped memory.
pub struct Start<'a> {
    /// The startup block, decoded from the runtime's copy. Its `id` is a
    /// snapshot the copy took while the manager may have been writing the
    /// ID record (K67), so it may be stale or torn: read the ID with
    /// [`crate::id::id`] or [`crate::id::wait_id`], which read the mapped
    /// block in order. So is its `request_prefix`: read that with
    /// [`crate::id::request_prefix`].
    pub block: Block<'a>,
    /// The root CNode's free slots, from SELF's first free slot.
    pub slots: Slots,
    /// The untyped pieces UNTYPED lists, in a pool off the main stack
    /// (module docs).
    pub untyped: &'a mut Pool<MAX_PIECES>,
}

impl<'a> Start<'a> {
    /// The named capability `name`, from CAPS.
    pub fn cap(&self, name: &str) -> Option<u64> {
        self.block.cap(name)
    }

    /// The slot of the object that CAPS names `name`, if there is one. A name
    /// alone doesn't say so: its slot may be empty by now, and the kernel's
    /// `cnode/identify` succeeds there too, with the kind `none`.
    pub fn object(&self, name: &str) -> Option<CSlot> {
        self.object_at(self.cap(name)?)
    }

    /// The same for an object whose root slot the process knows without a
    /// name, by the slot's address: the root server's block has no room for
    /// more names (`aspis_startup_block::root_server`).
    pub fn object_at(&self, address: u64) -> Option<CSlot> {
        let slot = self.slot(address)?;
        let root = CNode::from(idl_rt::kernel::Slot(slot.root));
        let there = cnode::Calls::identify(&root, slot.index, slot.depth);
        there
            .is_ok_and(|r| r.kind != cnode::types::Kind::NONE)
            .then_some(slot)
    }

    /// The process's session with its manager (ADR 0072, rule 5), from
    /// SELF. None when its creator gave it none. `aspis-session`'s `Manager`
    /// calls it.
    pub fn manager_session(&self) -> Option<Endpoint> {
        let address = self.block.self_.manager_session;
        (address != 0).then(|| Endpoint::from(idl_rt::kernel::Slot(address)))
    }

    /// The root slot that an address of the startup block's names, with
    /// every name a call needs for it. None for an address that isn't a root
    /// slot's own, nor one through the root server's bridge
    /// ([`crate::slots`]).
    pub fn slot(&self, address: u64) -> Option<CSlot> {
        let s = &self.block.self_;
        let all = Slots::from_self(s)?;
        if s.is_slot(address) {
            return all.slot(s.index(address)?);
        }
        let index = address & s.slots().wrapping_sub(1);
        all.slot(index).filter(|c| c.address == address)
    }

    /// The addresses that the default layout leaves to the program, for the
    /// windows and the thread stacks it maps ([`FREE`]). None from the second
    /// call on: whoever has the area is the only one who maps there. None
    /// too when the startup block names something inside it, as another
    /// layout's might (C78).
    pub fn area(&self) -> Option<Area> {
        static GIVEN: AtomicBool = AtomicBool::new(false);
        let (b, m) = (&self.block, &self.block.main_thread);
        let named = [
            b.image.base,
            b.library.base,
            b.environment.map_or(0, |e| e.address),
            m.stack_base,
            m.ipc_buffer,
            m.thread_pointer,
        ];
        if named.iter().any(|a| FREE.contains(a)) || GIVEN.swap(true, Ordering::Relaxed) {
            return None;
        }
        let space = AddressSpace::from(idl_rt::kernel::Slot(b.self_.address_space));
        let pages = (FREE.end - FREE.start) / PAGE as u64;
        // SAFETY: SELF's address space is the process's own. The creator
        // mapped nothing in the range: it is outside every range of the
        // default layout, which the constants beside it check, and the
        // block names nothing in it. The flag gives the range once, so
        // nothing else maps there but by a promise of its own.
        unsafe { Area::new(space, FREE.start, pages) }
    }

    /// The environment, which the creator mapped for the process's life:
    /// empty if it gave none.
    pub fn environment(&self) -> &'static [u8] {
        environment()
    }

    /// The processor features every core has
    /// (`aspis_startup_block::feature`): 0 when the block doesn't say, as a
    /// 1.0 block doesn't. The word never changes once the process runs, so
    /// the copy's is current. A spawner gives it to `aspis-spawn`, which
    /// copies it into every process.
    pub fn cpu_features(&self) -> u64 {
        self.block.cpu_features.unwrap_or(0)
    }

    /// The process's namespace (ADR 0078, rule 10): each path prefix, with
    /// the address of the capability it leads to, a session of the directory
    /// there or a bind grant to get one with ([`Prefix::grant`]). They come
    /// in the order of their octets, at most
    /// [`MAX_PREFIXES`](aspis_startup_block::MAX_PREFIXES). None at all when
    /// the creator gave no namespace: then the process can't name a path.
    /// `aspis-names`' client resolves paths with them.
    pub fn prefixes(&self) -> impl Iterator<Item = (Prefix<'a>, u64)> + use<'a> {
        self.block.prefixes()
    }

    /// The value of `SYSTYPE` in variant links (ADR 0078, rule 9), if the
    /// creator set one.
    pub fn systype(&self) -> Option<Systype> {
        self.block.namespace?.systype
    }
}

/// Hands `start` to `f` for as long as the process lives, so that `f` can
/// give it to another thread ([`crate::handoff`]). Neither ever returns.
///
/// It is for a program whose main thread only makes the thread that does the
/// work: `main` is called once, so there is one `start` to give.
pub fn for_good(start: &mut Start<'_>, f: impl FnOnce(&'static mut Start<'static>) -> !) -> ! {
    /// Keeps the frames where a panic of `f` would unwind past them, as it
    /// does on a host. On the target no panic unwinds.
    struct Stays;
    impl Drop for Stays {
        fn drop(&mut self) {
            loop {
                core::hint::spin_loop();
            }
        }
    }
    let _stays = Stays;
    let start = core::ptr::from_mut(start).cast::<Start<'static>>();
    // SAFETY: this is the only reference to the value from here on: the
    // caller's was given up for it, and never comes back, since this doesn't
    // return, and `Stays` lets nothing unwind past it. For the same reason
    // the value and all that it borrows, from this thread's frames or longer
    // lived, stay where they are for the process's life. A lifetime changes
    // no layout.
    f(unsafe { &mut *start })
}

/// Where the environment is: its address, and its length, which is written
/// last. 0 octets until [`install_environment`].
static ENVIRONMENT: (AtomicUsize, AtomicUsize) = (AtomicUsize::new(0), AtomicUsize::new(0));

/// Records where the environment is, for [`environment`]. [`run`] does it.
///
/// # Safety
///
/// `length` octets at `address` are readable and never change, for the
/// process's life, as K65 has it of the creator's mapping.
pub unsafe fn install_environment(address: usize, length: usize) {
    ENVIRONMENT.0.store(address, Ordering::Relaxed);
    ENVIRONMENT.1.store(length, Ordering::Release);
}

/// The process's environment. Empty before the start recorded it, and in a
/// process without one.
pub fn environment() -> &'static [u8] {
    let length = ENVIRONMENT.1.load(Ordering::Acquire);
    if length == 0 {
        return &[];
    }
    let p = core::ptr::with_exposed_provenance::<u8>(ENVIRONMENT.0.load(Ordering::Relaxed));
    // SAFETY: `install_environment`'s caller's promise: these octets are
    // readable and never change, for the process's life. The address was
    // written before the length, which was seen.
    unsafe { core::slice::from_raw_parts(p, length) }
}

/// Why the start failed, before `main`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The block didn't decode.
    Block(aspis_startup_block::Error),
    /// The thread control block's word 8 isn't MAIN_THREAD's IPC buffer.
    Tcb,
    /// The library's entry table was refused.
    Library(InstallError),
    /// SELF's root CNode couldn't be recorded.
    Root(RecordError),
    /// SELF's shape gives no free slots.
    Slots,
    /// The start ran a second time in the process, which its contract
    /// forbids: refused before it touches the untyped pool.
    Twice,
}

impl Failure {
    /// The code in `x1` of the start's exit: the kind in bits 8 to 15,
    /// and for a block, the decoder's error's index in
    /// `aspis_startup_block::Error::ALL` in bits 0 to 7.
    pub fn code(self) -> u64 {
        match self {
            Failure::Block(e) => {
                let i = aspis_startup_block::Error::ALL
                    .iter()
                    .position(|&x| x == e)
                    .unwrap_or(0xff);
                0x100 | i as u64
            }
            Failure::Tcb => 0x200,
            Failure::Library(_) => 0x300,
            Failure::Root(_) => 0x400,
            Failure::Slots => 0x500,
            Failure::Twice => 0x600,
        }
    }
}

/// Step 3 of the start, but the library: records the root CNode, and
/// makes the slot allocator and fills `untyped` with UNTYPED's pieces,
/// from a decoded block. Host tests run it on a block of their own.
pub fn prepare<'a>(
    block: Block<'a>,
    untyped: &'a mut Pool<MAX_PIECES>,
) -> Result<Start<'a>, Failure> {
    let s = block.self_;
    cspace::install_root(
        idl_rt::kernel::Slot(s.root_cnode),
        s.radix,
        s.guard_size,
        s.guard,
    )
    .map_err(Failure::Root)?;
    let slots = Slots::from_self(&s).ok_or(Failure::Slots)?;
    untyped.load(block.untyped.as_ref());
    Ok(Start {
        block,
        slots,
        untyped,
    })
}

/// The start's effects on the thread and the process, besides decoding
/// the block: [`run`]'s are the target's, a host test's its own.
pub trait Effects {
    /// Reads the thread control block's word 8 at thread pointer `tp`.
    fn tcb_word(&mut self, tp: u64) -> u64;
    /// Sets `TPIDR_EL0` to `tp`.
    fn set_thread_pointer(&mut self, tp: u64);
    /// Installs the kernel interface library mapped at `base`.
    fn install_library(&mut self, base: u64) -> Result<(), InstallError>;
    /// Records the ID record's payload, at offset `at` in the mapped
    /// block, and the request-ID prefix, at `prefix`, if it has one.
    fn install_id(&mut self, at: usize, prefix: Option<usize>);
}

/// Steps 1 to 3 of the start (module docs) on the runtime's copy of the
/// block: decodes it; checks the thread control block's word 8 at
/// MAIN_THREAD's thread pointer, then sets `TPIDR_EL0` to it; installs
/// the library and the ID's place; and [`prepare`]s, into `untyped`. Each
/// failure is the [`Failure`] [`run`] exits with, and nothing after it
/// runs: so a block whose thread control block is wrong never sets
/// `TPIDR_EL0`.
pub fn startup<'a>(
    copy: &'a [u8],
    e: &mut impl Effects,
    untyped: &'a mut Pool<MAX_PIECES>,
) -> Result<Start<'a>, Failure> {
    let decoded = Block::decode(copy).map_err(Failure::Block)?;
    let m = decoded.main_thread;
    if e.tcb_word(m.thread_pointer) != m.ipc_buffer {
        return Err(Failure::Tcb);
    }
    e.set_thread_pointer(m.thread_pointer);
    e.install_library(decoded.library.base)
        .map_err(Failure::Library)?;
    e.install_id(decoded.id_offset(), decoded.request_prefix_offset());
    prepare(decoded, untyped)
}

/// The program's start (module docs). [`entry!`](crate::entry)'s `_start`
/// calls it.
///
/// # Safety
///
/// `block` is the startup block's page as the creator mapped it: page-
/// aligned, readable for the process's life, and only the ID record and
/// the request-ID prefix ever written again (K67). MAIN_THREAD's thread pointer and IPC buffer are
/// mapped read-write for the main thread, as the creator's start area
/// maps them, and LIBRARY's range holds the kernel interface library,
/// mapped as the library's `install` requires. ENVIRONMENT's range, if
/// there is one, is mapped readable for the process's life, and nobody
/// writes its memory again. The thread is the
/// process's main thread, at its start, and `run` is called once.
#[cfg(target_os = "none")]
pub unsafe fn run(block: *const u8, main: fn(&mut Start<'_>) -> u64) -> ! {
    use crate::exit::{exit, start_failed};

    /// The untyped pool, off the main stack (module docs).
    struct PoolCell(core::cell::UnsafeCell<Pool<MAX_PIECES>>);
    // SAFETY: only `run` refers to the cell, once (its `STARTED` guard),
    // on the main thread before any other thread of the process exists.
    unsafe impl Sync for PoolCell {}
    static POOL: PoolCell = PoolCell(core::cell::UnsafeCell::new(Pool::new()));

    /// The target's effects, under `run`'s caller's promise. Only `run`
    /// makes one.
    struct Target {
        block: *const u8,
    }

    impl Effects for Target {
        fn tcb_word(&mut self, tp: u64) -> u64 {
            let word = core::ptr::with_exposed_provenance::<u64>(
                (tp + aspis_startup_block::layout::TCB_IPC_BUFFER) as usize,
            );
            // SAFETY: `run`'s caller's promise: MAIN_THREAD's thread
            // pointer is the main thread's thread-pointer area, mapped
            // read-write, whose word 8 the creator wrote; the thread
            // pointer is 16-aligned (the decoder checked).
            u64::from_le(unsafe { word.read_volatile() })
        }

        fn set_thread_pointer(&mut self, tp: u64) {
            // SAFETY: `startup` calls this only once word 8 at `tp` held
            // MAIN_THREAD's IPC buffer, so a nonzero TPIDR_EL0 points at a
            // runtime thread control block, `crate::buffer`'s invariant.
            // It touches no memory itself.
            unsafe {
                core::arch::asm!(
                    "msr tpidr_el0, {tp}",
                    tp = in(reg) tp,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }

        fn install_library(&mut self, base: u64) -> Result<(), InstallError> {
            let library = core::ptr::with_exposed_provenance::<u8>(base as usize);
            // SAFETY: `run`'s caller's promise: LIBRARY's range holds the
            // library, mapped read-only for the process's life.
            unsafe { crate::library::install(library) }
        }

        fn install_id(&mut self, at: usize, prefix: Option<usize>) {
            // SAFETY: `run`'s caller's promise: the block's page stays
            // readable for the process's life; the ID record's payload
            // and the prefix are 8-aligned within it, at the offsets the
            // decoder found.
            unsafe {
                let prefix = prefix.map_or(core::ptr::null(), |p| self.block.add(p));
                crate::id::install(self.block.add(at), prefix);
            }
        }
    }

    // A second start, against the contract, stops here, before the block's
    // copy and the pool's one reference.
    static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if STARTED.swap(true, core::sync::atomic::Ordering::Relaxed) {
        start_failed(Failure::Twice.code());
    }

    // 1. The copy.
    let mut copy = [0u8; PAGE];
    for (i, b) in copy.iter_mut().enumerate() {
        // SAFETY: the caller's promise: the page is readable. Volatile,
        // since the manager may write the ID record meanwhile.
        *b = unsafe { block.add(i).read_volatile() };
    }

    // SAFETY: `STARTED` lets one `run` past, whatever its callers do, so
    // this is the one reference to the pool there ever is, and it lives as
    // long as the process.
    let pool = unsafe { &mut *POOL.0.get() };

    // 2 and 3: the decode, the thread pointer, the library, the root
    // CNode, the ID's place, the allocators.
    let mut start = match startup(&copy, &mut Target { block }, pool) {
        Ok(s) => s,
        Err(f) => start_failed(f.code()),
    };
    let m = &start.block.main_thread;
    crate::thread::install_main_stack(m.stack_base, m.stack_size);
    if let Some(e) = start.block.environment {
        // SAFETY: the caller's promise that this is the block its creator
        // made: ENVIRONMENT names a mapping for the process's life, which
        // is read-only and whose memory nobody writes again (K65).
        unsafe { install_environment(e.address as usize, e.length as usize) };
    }

    // 4. The program.
    exit(main(&mut start))
}

/// Gives a user program its entry point and its panic handler (module
/// docs).
///
/// ```ignore
/// fn main(start: &mut aspis_rt::start::Start<'_>) -> u64 { 0 }
/// aspis_rt::entry!(main);
/// // or, with a panic function of type fn(&PanicInfo<'_>) -> !:
/// aspis_rt::entry!(main, panic = aspis_rt::testing::fail);
/// // or, in a program with `std`, which has a panic handler of its own:
/// aspis_rt::entry!(main, no_panic_handler);
/// ```
///
/// `main` returns the process's exit status. A panic calls the panic
/// function, by default [`crate::exit::panic`]. Only a program's binary
/// uses the macro, once, for the target; it emits nothing elsewhere, so
/// the crate stays buildable on a host.
#[macro_export]
macro_rules! entry {
    ($main:path $(,)?) => {
        $crate::entry!($main, panic = $crate::exit::panic);
    };
    ($main:path, panic = $panic:path $(,)?) => {
        $crate::entry!($main, no_panic_handler);

        #[cfg(target_os = "none")]
        #[panic_handler]
        fn __aspis_rt_panic(info: &::core::panic::PanicInfo<'_>) -> ! {
            $panic(info)
        }
    };
    ($main:path, no_panic_handler $(,)?) => {
        /// The entry point's Rust half: the start, with the block's
        /// address from `x0`. Only `_start` calls it.
        ///
        /// # Safety
        ///
        /// `aspis_rt::start::run`'s contract: the program's entry point,
        /// started by its creator on the main thread with the startup
        /// block's address in `block` and the start area mapped (K65;
        /// ADR 0060, rule 4), once.
        #[cfg(target_os = "none")]
        unsafe extern "C" fn __aspis_rt_start(block: *const u8) -> ! {
            // SAFETY: the function's contract is `run`'s, which `_start`,
            // its one caller, meets.
            unsafe { $crate::start::run(block, $main) }
        }

        // The entry point: no frame to return to, x0 kept for the Rust
        // half.
        #[cfg(target_os = "none")]
        ::core::arch::global_asm!(
            ".section .text._start,\"ax\",%progbits",
            ".global _start",
            ".type _start,%function",
            "_start:",
            "    mov x29, xzr",
            "    mov x30, xzr",
            "    b {start}",
            ".size _start, . - _start",
            start = sym __aspis_rt_start,
        );
    };
}
