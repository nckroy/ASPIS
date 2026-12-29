// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The loader's heap, which only the disk's passphrase takes (`disk.rs`). It has no memory until
//! [`open`] gives it some.
//!
//! It clears nothing that it is given back: what holds a secret in `aspis-unlock` clears itself.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::NonNull;

/// It takes blocks of up to 512 MiB.
type Lists = rlsf::Tlsf<'static, u32, u16, 24, 16>;

struct Heap(UnsafeCell<Lists>);

// SAFETY: the loader runs on one core, with every interrupt masked, and an exception never returns to
// what it interrupted. So no call is ever made inside another.
unsafe impl Sync for Heap {}

#[global_allocator]
static HEAP: Heap = Heap(UnsafeCell::new(Lists::new()));

/// Gives the heap its memory.
pub fn open(memory: &'static mut [u8]) {
    // SAFETY: nothing else has the memory, for good, and nothing else uses the lists now (`Sync`, above).
    unsafe { (*HEAP.0.get()).insert_free_block_ptr(NonNull::from(memory)) };
}

// SAFETY: `rlsf` gives blocks as asked for, each to one owner, out of memory that nobody else has.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: nothing else uses the lists now.
        let block = unsafe { (*self.0.get()).allocate(layout) };
        block.map_or(core::ptr::null_mut(), NonNull::as_ptr)
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        // SAFETY: as above, and the caller's contract: a live block, which isn't null, of this layout.
        unsafe { (*self.0.get()).deallocate(NonNull::new_unchecked(at), layout.align()) }
    }
}
