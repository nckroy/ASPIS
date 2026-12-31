// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! A heap that a program opens over memory of its own and gives back, for work
//! that takes much memory for a short time: Argon2id for a passphrase takes 256
//! MiB (ADR 0097, rule 5; ADR 0110).
//!
//! It is one thread's, the one that opens it. Before that, after [`Given::close`],
//! and for any other thread there is no memory, and an allocation fails. A block
//! that another thread frees ends the process, as in [`super::Arenas`].
//!
//! ```ignore
//! #[global_allocator]
//! static HEAP: Clearing<Given<ThreadPointer>> = Clearing::new(Given::new());
//! ```

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};

use super::Threads;
use crate::window::Rw;

/// Free lists for blocks below 512 MiB, in sixteenths of each power of two.
type Lists = rlsf::Tlsf<'static, u32, u16, 24, 16>;

struct Inner {
    lists: Lists,
    /// The memory, while it is open.
    window: Option<Rw>,
    /// The blocks that are out.
    live: usize,
}

/// The heap.
pub struct Given<T> {
    inner: UnsafeCell<Inner>,
    /// The thread that has it, or 0.
    owner: AtomicU64,
    threads: PhantomData<fn() -> T>,
}

// SAFETY: `inner` is only touched by the thread that `owner` names, or by the one
// that has just put itself there in place of 0 (`Given::open`).
unsafe impl<T: Threads> Sync for Given<T> {}

/// The heap can't be given back: blocks are still out, or it is another thread's,
/// or nobody's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InUse;

impl<T: Threads> Default for Given<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Threads> Given<T> {
    pub const fn new() -> Self {
        Self {
            inner: UnsafeCell::new(Inner {
                lists: Lists::new(),
                window: None,
                live: 0,
            }),
            owner: AtomicU64::new(0),
            threads: PhantomData,
        }
    }

    fn is_mine(&self) -> bool {
        let me = T::current();
        me != 0 && self.owner.load(Ordering::Acquire) == me
    }

    /// Opens it for the calling thread over a window on memory that nobody else
    /// has, and that nobody takes away before [`Given::close`]: an object that the
    /// program made for this. The window comes back if the heap is open already, or
    /// if there is too little in it for any block.
    pub fn open(&self, window: Rw) -> Result<(), Rw> {
        let me = T::current();
        let taken = me != 0
            && self
                .owner
                .compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire)
                .is_ok();
        if !taken {
            return Err(window);
        }
        let at = core::ptr::with_exposed_provenance_mut::<u8>(window.address() as usize);
        let memory = NonNull::new(core::ptr::slice_from_raw_parts_mut(
            at,
            window.len() as usize,
        ));
        // SAFETY: the calling thread has just taken the heap, so nothing else refers
        // to it. The window maps the memory to read and write for as long as it
        // lives, which is in here from now on, and it is only given back once the
        // lists are gone. Nobody else has the memory, by this function's contract.
        unsafe {
            let inner = &mut *self.inner.get();
            let fits = memory.and_then(|m| inner.lists.insert_free_block_ptr(m));
            if fits.is_none() {
                self.owner.store(0, Ordering::Release);
                return Err(window);
            }
            inner.window = Some(window);
        }
        Ok(())
    }

    /// Gives the memory back, once no block of it is out.
    pub fn close(&self) -> Result<Rw, InUse> {
        if !self.is_mine() {
            return Err(InUse);
        }
        // SAFETY: the heap is the calling thread's, and no other call of its is under
        // way, since none of them calls anything that allocates.
        let window = unsafe {
            let inner = &mut *self.inner.get();
            if inner.live > 0 {
                return Err(InUse);
            }
            inner.lists = Lists::new();
            inner.window.take()
        };
        self.owner.store(0, Ordering::Release);
        window.ok_or(InUse)
    }
}

// SAFETY: `rlsf` gives blocks as asked for, each to one owner, out of memory that
// nobody else has (`Given::open`), and none is out when that memory goes
// (`Given::close`).
unsafe impl<T: Threads> GlobalAlloc for Given<T> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !self.is_mine() {
            return core::ptr::null_mut();
        }
        // SAFETY: as in `close`.
        let inner = unsafe { &mut *self.inner.get() };
        match inner.lists.allocate(layout) {
            Some(block) => {
                inner.live += 1;
                block.as_ptr()
            }
            None => core::ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        assert!(self.is_mine(), "a block of another thread's heap");
        // SAFETY: as in `close`, and the caller's contract: a live block, which isn't
        // null, of this layout.
        unsafe {
            let inner = &mut *self.inner.get();
            inner
                .lists
                .deallocate(NonNull::new_unchecked(at), layout.align());
            inner.live -= 1;
        }
    }
}
