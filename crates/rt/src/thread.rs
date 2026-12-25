// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Making the process's own threads (ADR 0060, rule 7; kernel
//! specification K64 and K65).
//!
//! A process makes its threads from its own untyped memory, which spawn
//! gave it (K64). [`Builder::make`] does every step but the scheduling
//! context's configuration:
//!
//! 1. retypes a thread and a scheduling context from the [`Pool`], into
//!    slots from the [`Slots`];
//! 2. makes three anonymous memory objects, the stack, the IPC buffer and
//!    the thread-pointer area, and maps them read-write in the process's
//!    own address space, inside a window the caller chose, each between
//!    unmapped guard pages;
//! 3. writes the thread control block (TLS variant 1): word 0, kept for
//!    relibc, is 0, and word 8 the IPC buffer's address; and copies the
//!    `PT_TLS` template after it, with the rest of its memory size zero;
//! 4. sets the thread's spaces to the process's own, its IPC buffer, its
//!    fault endpoint to the process's, and its maximum controlled priority
//!    and priority against the main thread, which is the authority (K63);
//! 5. writes its registers through `thread/write_registers`, on the
//!    full-right capability the retype gave: the program counter, the
//!    stack pointer, the arguments, and `tpidr`, the thread-pointer
//!    area's base (ADR 0060, rule 7). The main thread sets its own
//!    `TPIDR_EL0` from the startup block instead (rule 4).
//!
//! The scheduling context is configured by whoever holds scheduling
//! control for its core: the process's manager, over its session (C18;
//! K14). Then [`Made::bind_and_resume`] binds it and starts the thread.
//!
//! The window's layout, from its base: a guard page, the stack, a guard
//! page, the IPC buffer, a guard page, the thread-pointer area, a guard
//! page ([`Builder::span`]).

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_interfaces::aspis::kernel::{memory::v1 as memory, thread::v1 as thread};
use aspis_startup_block::layout::{TCB_IPC_BUFFER, TCB_LEN, tp_pages};
use aspis_startup_block::{MainThread, SelfRecord};
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;

use crate::kernel::{Memory, SchedContext, Thread};
use crate::slots::{CSlot, Slots};
use crate::untyped::{AllocError, Object, Pool};
use crate::window::{Area, NO_PAGER_TIMEOUT};

/// A page.
const PAGE: u64 = 4096;

/// A thread's default stack: 64 KiB.
pub const DEFAULT_STACK: u64 = 64 << 10;

/// The default scheduling context's size, as a power of two: 256 octets,
/// the smallest (K15).
pub const DEFAULT_SC_BITS: u8 = 8;

/// Where the main thread's stack is: its lowest address, and its length,
/// which is written last. 0 octets until [`install_main_stack`].
static MAIN_STACK: (AtomicU64, AtomicU64) = (AtomicU64::new(0), AtomicU64::new(0));

/// Records where the main thread's stack is, for [`stack_left`].
/// [`crate::start::run`] does it, from the startup block.
pub fn install_main_stack(base: u64, size: u64) {
    MAIN_STACK.0.store(base, Ordering::Relaxed);
    MAIN_STACK.1.store(size, Ordering::Release);
}

/// The main thread's stack, its lowest address and its length, for a caller
/// that runs on it. None for every other.
#[cfg(all(aspis_test_build, target_os = "none"))]
pub(crate) fn main_stack() -> Option<(u64, u64)> {
    stack_left()?;
    let size = MAIN_STACK.1.load(Ordering::Acquire);
    Some((MAIN_STACK.0.load(Ordering::Relaxed), size))
}

/// The octets left of the calling thread's stack, down to its guard page.
/// None if it isn't the main thread, whose stack is the only one that the
/// runtime keeps in mind.
pub fn stack_left() -> Option<u64> {
    let here = 0u8;
    // A local variable is about where the stack pointer is.
    let here = core::hint::black_box(&here);
    let size = MAIN_STACK.1.load(Ordering::Acquire);
    let base = MAIN_STACK.0.load(Ordering::Relaxed);
    let left = (core::ptr::from_ref(here).addr() as u64).checked_sub(base)?;
    (left < size).then_some(left)
}

/// A `PT_TLS` template, as the startup block's MAIN_THREAD record gives
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tls {
    /// The template's address in the process.
    pub template: u64,
    /// Its file size: the octets copied.
    pub filesz: u64,
    /// Its memory size: the octets past `filesz` are zero.
    pub memsz: u64,
    /// Its alignment, a power of two of at most a page.
    pub align: u64,
}

impl Tls {
    /// The main thread's template, from the startup block's MAIN_THREAD
    /// record, or None when the program has no `PT_TLS` segment. A
    /// program with one passes it to [`Builder::tls`], or its threads'
    /// TLS blocks hold zeros, not the template's values.
    pub fn of(m: &MainThread) -> Option<Tls> {
        m.has_tls().then_some(Tls {
            template: m.tls_template,
            filesz: m.tls_filesz,
            memsz: m.tls_memsz,
            align: m.tls_align,
        })
    }

    /// The template's offset from the thread pointer, TLS variant 1 as
    /// lld and musl compute it: `16 + ((vaddr − 16) mod align)`. The
    /// thread pointer is page-aligned, so the template's address modulo
    /// its alignment is its `p_vaddr`'s.
    pub fn offset(&self) -> u64 {
        let align = self.align.max(1);
        TCB_LEN + (self.template.wrapping_sub(TCB_LEN) & (align - 1))
    }
}

/// Why a thread wasn't made. The builder deletes what it made before the
/// failure, best-effort, and gives back its slots.
#[derive(Clone, Debug, PartialEq)]
pub enum BuildError {
    /// The template's alignment isn't a power of two of at most a page,
    /// its file size passes its memory size, or the sizes overflow.
    BadTls,
    /// The stack size isn't a nonzero multiple of a page, the window
    /// isn't page-aligned or passes the address's end, or there are more
    /// than 8 arguments.
    BadStack,
    /// No free slot.
    NoSlots,
    /// The pool made nothing.
    Alloc(AllocError),
    /// A map failed.
    Map(CallError<'static, memory::errors::Error<'static>>),
    /// A thread call failed.
    Thread(CallError<'static, thread::errors::Error<'static>>),
}

/// A thread's description, before it is made (module docs).
#[derive(Clone, Copy, Debug)]
pub struct Builder {
    self_: SelfRecord,
    window: u64,
    stack: u64,
    tls: Option<Tls>,
    sc_bits: u8,
    priority: u8,
    mcp: u8,
    resident: bool,
}

/// A thread made and ready to bind: its capabilities, with every right,
/// and where its pieces are.
#[derive(Clone, Copy, Debug)]
pub struct Made {
    /// The thread, with every right.
    pub thread: Thread,
    /// Its scheduling context, unconfigured and unbound.
    pub sc: SchedContext,
    /// The stack, IPC buffer and thread-pointer area's objects.
    pub stack: Memory,
    pub ipc: Memory,
    pub tp: Memory,
    /// Where they are mapped.
    pub stack_top: u64,
    pub ipc_buffer: u64,
    pub thread_pointer: u64,
}

impl Made {
    /// The registers of the thread before its first instruction, if it starts
    /// in `entry` with `argument`: to have it start again
    /// ([`crate::row_copier`]).
    pub(crate) fn at_entry(
        &self,
        entry: extern "C" fn(u64) -> !,
        argument: u64,
    ) -> thread::plain::Registers {
        let entry = entry as *const () as usize as u64;
        registers(entry, &[argument], self.stack_top, self.thread_pointer)
    }

    /// Binds the scheduling context, once its core's scheduling control
    /// configured it, and resumes the thread.
    pub fn bind_and_resume(
        &self,
    ) -> Result<(), CallError<'static, thread::errors::Error<'static>>> {
        thread::Calls::bind_context(&self.thread, self.sc.slot())?;
        thread::Calls::resume(&self.thread)
    }
}

impl Builder {
    /// A thread of the process SELF describes, mapped in the window from
    /// `window`, with the default stack and scheduling context, no TLS,
    /// and priority and maximum controlled priority 0. A program with a
    /// `PT_TLS` segment adds `.tls(Tls::of(&start.block.main_thread))`.
    pub fn new(self_: SelfRecord, window: u64) -> Builder {
        Builder {
            self_,
            window,
            stack: DEFAULT_STACK,
            tls: None,
            sc_bits: DEFAULT_SC_BITS,
            priority: 0,
            mcp: 0,
            resident: false,
        }
    }

    /// The stack's size: a nonzero multiple of a page.
    pub fn stack(mut self, size: u64) -> Builder {
        self.stack = size;
        self
    }

    /// The `PT_TLS` template to copy, from the startup block's MAIN_THREAD
    /// ([`Tls::of`]).
    pub fn tls(mut self, tls: Option<Tls>) -> Builder {
        self.tls = tls;
        self
    }

    /// The scheduling context's size, as a power of two, 8 to 12.
    pub fn sc_bits(mut self, bits: u8) -> Builder {
        self.sc_bits = bits;
        self
    }

    /// The thread's priority and maximum controlled priority, each at most
    /// the main thread's maximum controlled priority, which the kernel
    /// checks.
    pub fn priority(mut self, priority: u8, mcp: u8) -> Builder {
        self.priority = priority;
        self.mcp = mcp;
        self
    }

    /// Has [`Builder::make`] touch every page of the stack, so the job pays
    /// for all of it now, and the thread never waits for a page of it. For
    /// a thread that others' memory depends on.
    pub fn resident(mut self) -> Builder {
        self.resident = true;
        self
    }

    /// The TLS block's end, from the thread pointer.
    fn tls_end(&self) -> Result<u64, BuildError> {
        let Some(t) = self.tls else {
            return Ok(TCB_LEN);
        };
        if !t.align.is_power_of_two() || t.align > PAGE || t.filesz > t.memsz {
            return Err(BuildError::BadTls);
        }
        t.offset().checked_add(t.memsz).ok_or(BuildError::BadTls)
    }

    /// The thread-pointer area's pages.
    fn tp_pages(&self) -> Result<u64, BuildError> {
        tp_pages(self.tls_end()?).ok_or(BuildError::BadTls)
    }

    /// The window's length the thread takes: from its base to past its
    /// last guard page.
    pub fn span(&self) -> Result<u64, BuildError> {
        if self.stack == 0 || !self.stack.is_multiple_of(PAGE) {
            return Err(BuildError::BadStack);
        }
        let tp = self
            .tp_pages()?
            .checked_mul(PAGE)
            .ok_or(BuildError::BadTls)?;
        // Guard, stack, guard, IPC buffer, guard, thread-pointer area,
        // guard.
        self.stack
            .checked_add(tp)
            .and_then(|n| n.checked_add(5 * PAGE))
            .ok_or(BuildError::BadStack)
    }

    /// Makes the thread inside `area`, whose start is the window in place of
    /// [`Builder::new`]'s, ready to bind and resume. It starts in `entry`,
    /// with `argument`. The area is the thread's from here on, even when
    /// this fails. What `entry` needs besides, it finds in a static
    /// ([`crate::handoff`]).
    pub fn make_in<const N: usize>(
        &self,
        area: Area,
        pool: &mut Pool<N>,
        slots: &mut Slots,
        entry: extern "C" fn(u64) -> !,
        argument: u64,
    ) -> Result<Made, BuildError> {
        let there = Builder {
            window: area.base(),
            ..*self
        };
        if area.pages() < there.span()?.div_ceil(PAGE)
            || area.space().address() != self.self_.address_space
        {
            return Err(BuildError::BadStack);
        }
        let entry = entry as *const () as usize as u64;
        // SAFETY: the area's promise: nothing else maps or unmaps its
        // range, which holds the thread's span, in the process's own space.
        // It is consumed here and never given out again, so that holds for
        // the thread's life. `entry` is a function of the program's that
        // never returns, and takes the argument as the ABI has it.
        unsafe { there.make(pool, slots, entry, &[argument]) }
    }

    /// Makes the thread (module docs), ready to bind and resume, starting
    /// at `entry` with `args` in `x0` onward (at most 8).
    ///
    /// # Safety
    ///
    /// `[window, window + span())` is a page-aligned range of the
    /// process's own address space that nothing else maps, and nothing
    /// unmaps for the thread's life. On a host, memory the caller owns,
    /// valid for writes over that range.
    pub unsafe fn make<const N: usize>(
        &self,
        pool: &mut Pool<N>,
        slots: &mut Slots,
        entry: u64,
        args: &[u64],
    ) -> Result<Made, BuildError> {
        let span = self.span()?;
        let tp_pages = self.tp_pages()?;
        if args.len() > 8 || !self.window.is_multiple_of(PAGE) {
            return Err(BuildError::BadStack);
        }
        // The window's end, checked: every address below is under it.
        let end = self.window.checked_add(span).ok_or(BuildError::BadStack)?;
        let stack_base = self.window + PAGE;
        let stack_top = stack_base + self.stack;
        let ipc_buffer = stack_top + PAGE;
        let tp_base = ipc_buffer + 2 * PAGE;
        debug_assert_eq!(tp_base + tp_pages * PAGE + PAGE, end);

        let mut made = Undo::new(slots, self.self_.address_space);
        let thread_slot = made.slot()?;
        let sc_slot = made.slot()?;
        let stack_slot = made.slot()?;
        let ipc_slot = made.slot()?;
        let tp_slot = made.slot()?;
        let step = |made: &mut Undo<'_>, r: Result<usize, AllocError>, s: CSlot| {
            r.map_err(BuildError::Alloc)?;
            made.made(s);
            Ok::<(), BuildError>(())
        };
        let r = pool.retype(Object::Thread, 1, &thread_slot);
        step(&mut made, r, thread_slot)?;
        let r = pool.retype(Object::SchedContext(self.sc_bits), 1, &sc_slot);
        step(&mut made, r, sc_slot)?;
        let r = pool.make_memory(self.stack / PAGE, &stack_slot);
        step(&mut made, r, stack_slot)?;
        let r = pool.make_memory(1, &ipc_slot);
        step(&mut made, r, ipc_slot)?;
        let r = pool.make_memory(tp_pages, &tp_slot);
        step(&mut made, r, tp_slot)?;

        let space = Slot(self.self_.address_space);
        let rw = memory::types::MapRights(
            memory::types::MapRights::READ.0 | memory::types::MapRights::WRITE.0,
        );
        for (s, at, pages) in [
            (stack_slot, stack_base, self.stack / PAGE),
            (ipc_slot, ipc_buffer, 1),
            (tp_slot, tp_base, tp_pages),
        ] {
            let m = Memory::from(Slot(s.address));
            memory::Calls::map(&m, space, at, 0, pages, rw, NO_PAGER_TIMEOUT)
                .map_err(BuildError::Map)?;
            made.mapped(at, pages);
        }

        // The thread control block, then the template. The area is
        // fresh, so it reads as zero already; word 0 is written anyway.
        // The IPC buffer's first word is written too: map is lazy, and
        // the kernel registers only a resident page ("not resident"),
        // which a write makes it.
        let tcb = core::ptr::with_exposed_provenance_mut::<u64>(tp_base as usize);
        let ipc = core::ptr::with_exposed_provenance_mut::<u64>(ipc_buffer as usize);
        // SAFETY: the caller's promise: the window is the process's own,
        // and the thread-pointer area and the IPC buffer were just mapped
        // read-write at `tp_base` and `ipc_buffer`, page-aligned, at least
        // a page each, so the words lie in them. Nothing else uses them
        // yet.
        unsafe {
            ipc.write_volatile(0);
            tcb.write_volatile(0);
            tcb.wrapping_add((TCB_IPC_BUFFER / 8) as usize)
                .write_volatile(ipc_buffer.to_le());
        }
        if self.resident {
            for page in 0..self.stack / PAGE {
                let at = stack_base + page * PAGE;
                let at = core::ptr::with_exposed_provenance_mut::<u64>(at as usize);
                // SAFETY: as above: the stack was just mapped read-write
                // from `stack_base`, and nothing uses it yet.
                unsafe { at.write_volatile(0) };
            }
        }
        if let Some(t) = self.tls {
            // SAFETY: `tls_end` kept the block inside the area's pages,
            // and the template is the process's own read-only data
            // (MAIN_THREAD's, which the creator mapped).
            unsafe { copy_tls(tp_base, &t) };
        }

        let th = Thread::from(Slot(thread_slot.address));
        let thread_err = BuildError::Thread;
        thread::Calls::configure_space(&th, Slot(self.self_.root_cnode), space)
            .map_err(thread_err)?;
        thread::Calls::set_ipc_buffer(&th, Some(Slot(ipc_slot.address)), ipc_buffer)
            .map_err(thread_err)?;
        if self.self_.fault_endpoint != 0 {
            thread::Calls::set_endpoint(
                &th,
                thread::types::EndpointRole::FAULT,
                Some(Slot(self.self_.fault_endpoint)),
            )
            .map_err(thread_err)?;
        }
        let authority = Slot(self.self_.main_thread);
        thread::Calls::set_mcp(&th, authority, self.mcp).map_err(thread_err)?;
        thread::Calls::set_priority(&th, authority, self.priority).map_err(thread_err)?;
        thread::Calls::write_registers(&th, &registers(entry, args, stack_top, tp_base))
            .map_err(thread_err)?;
        made.keep();
        Ok(Made {
            thread: th,
            sc: SchedContext::from(Slot(sc_slot.address)),
            stack: Memory::from(Slot(stack_slot.address)),
            ipc: Memory::from(Slot(ipc_slot.address)),
            tp: Memory::from(Slot(tp_slot.address)),
            stack_top,
            ipc_buffer,
            thread_pointer: tp_base,
        })
    }
}

/// A thread's registers before its first instruction, with `args` in `x0`
/// onward.
fn registers(entry: u64, args: &[u64], stack_top: u64, tpidr: u64) -> thread::plain::Registers {
    let mut x = [0u64; 31];
    for (r, a) in x.iter_mut().zip(args) {
        *r = *a;
    }
    thread::plain::Registers {
        x,
        sp: stack_top,
        pc: entry,
        spsr: 0,
        tpidr,
    }
}

/// Copies the template to `tp + offset`, and zeros the rest of its memory
/// size.
///
/// # Safety
///
/// `[tp, tp + offset + memsz)` is mapped writable and the process's own,
/// and `[template, template + filesz)` readable.
unsafe fn copy_tls(tp: u64, t: &Tls) {
    let dst =
        core::ptr::with_exposed_provenance_mut::<u8>(tp as usize).wrapping_add(t.offset() as usize);
    let src = core::ptr::with_exposed_provenance::<u8>(t.template as usize);
    for i in 0..t.memsz as usize {
        let b = if (i as u64) < t.filesz {
            // SAFETY: the caller's promise: the template's file octets
            // are readable.
            unsafe { src.add(i).read_volatile() }
        } else {
            0
        };
        // SAFETY: the caller's promise: the block is writable.
        unsafe { dst.add(i).write_volatile(b) };
    }
}

/// What a [`Builder::make`] made so far, undone if it fails.
struct Undo<'a> {
    slots: &'a mut Slots,
    /// Slots taken, and whether each holds an object.
    taken: [(Option<CSlot>, bool); 5],
    mappings: [(u64, u64); 3],
    nmapped: usize,
    /// The process's address space.
    space: u64,
    keep: bool,
}

impl<'a> Undo<'a> {
    fn new(slots: &'a mut Slots, space: u64) -> Undo<'a> {
        Undo {
            slots,
            taken: [(None, false); 5],
            mappings: [(0, 0); 3],
            nmapped: 0,
            space,
            keep: false,
        }
    }

    fn slot(&mut self) -> Result<CSlot, BuildError> {
        let s = self.slots.alloc().ok_or(BuildError::NoSlots)?;
        if let Some(t) = self.taken.iter_mut().find(|t| t.0.is_none()) {
            *t = (Some(s), false);
        }
        Ok(s)
    }

    fn made(&mut self, s: CSlot) {
        if let Some(t) = self.taken.iter_mut().find(|t| t.0 == Some(s)) {
            t.1 = true;
        }
    }

    fn mapped(&mut self, at: u64, pages: u64) {
        if let Some(m) = self.mappings.get_mut(self.nmapped) {
            *m = (at, pages);
            self.nmapped += 1;
        }
    }

    fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for Undo<'_> {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        use aspis_interfaces::aspis::kernel::{address_space::v1 as space, cnode::v1 as cnode};
        // Unmap, then delete the objects, then give the slots back.
        let sp = crate::kernel::AddressSpace::from(Slot(self.space));
        for (at, pages) in self.mappings.iter().take(self.nmapped) {
            let _ = space::Calls::unmap(&sp, *at, *pages);
        }
        for (s, holds) in self.taken.iter().rev() {
            let Some(s) = s else { continue };
            if *holds {
                let root = crate::kernel::CNode::from(Slot(s.root));
                if cnode::Calls::delete(&root, s.index, s.depth).is_err() {
                    // Still holds something: don't reuse the slot.
                    continue;
                }
            }
            self.slots.free(s);
        }
    }
}
