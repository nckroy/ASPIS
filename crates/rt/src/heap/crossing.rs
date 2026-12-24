// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Crossing`]: as many arenas as a program says, one for each thread that
//! allocates, whose blocks **any thread may free**. For a program whose
//! threads hand each other values that own memory, such as the network
//! server (C29).
//!
//! - **A thread names its arena** ([`Crossing::claim`]), once, and keeps it
//!   for as long as the process lives. One that has none gets no memory.
//! - **Only an arena's own thread touches its lists.** Another thread that
//!   frees a block of it leaves the block on a list beside them: one atomic
//!   word, which the freeing threads push to with compare and swap, and
//!   which the arena's thread takes whole at its next allocation or release.
//!   There is no lock, so no thread waits for one that has less processor
//!   time. Since the list is only ever taken whole, a push that finds the
//!   head it had read is right even if the list was taken meanwhile and has
//!   the same block at its head again.
//! - **The list's link is in the freed block itself** ([`Back`]). Every block
//!   is asked for with room for one, which costs nothing: the smallest block
//!   of `rlsf` has as much.
//! - **An owner that never allocates or frees again keeps what others gave
//!   back,** and its arena stays that much smaller. [`Crossing::collect`]
//!   takes it without either.
//! - [`Clearing`](super::Clearing) is over it as over
//!   [`Arenas`](super::Arenas), so the thread that frees a block clears it,
//!   before the block goes on the list.
//!
//! ```ignore
//! struct Rooms;
//! impl Sizes<2> for Rooms {
//!     const OCTETS: [usize; 2] = [1 << 20, 64 << 10];
//! }
//! #[global_allocator]
//! static HEAP: Clearing<Crossing<ThreadPointer, Rooms, 2, { total::<Rooms, 2>() }>> =
//!     Clearing::new(Crossing::new());
//! ```

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::Range;
use core::ptr::{NonNull, null_mut};
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use super::{Lists, Threads, misuse, takes};

/// The octets of each arena. A type of its own and not a value of
/// [`Crossing`]'s, so that a static of zeros takes no room in the program's
/// file.
pub trait Sizes<const N: usize> {
    /// Each a multiple of [`PAGE`], and at most [`LARGEST`].
    const OCTETS: [usize; N];
}

/// What all arenas take together: [`Crossing`]'s last parameter.
pub const fn total<S: Sizes<N>, const N: usize>() -> usize {
    before::<S, N>(N)
}

/// The octets of the arenas before this one, of which there are at most `N`.
#[expect(clippy::indexing_slicing, reason = "no `get` in a const fn")]
const fn before<S: Sizes<N>, const N: usize>(arena: usize) -> usize {
    let (mut sum, mut i) = (0, 0);
    while i < arena {
        sum += S::OCTETS[i];
        i += 1;
    }
    sum
}

/// No page holds two arenas, so that each is its thread's alone.
pub const PAGE: usize = 4096;
/// An arena past this would be cut into pieces that never join.
pub const LARGEST: usize = 32 << 20;

/// What a freed block holds while it waits for its arena's thread.
struct Back {
    next: *mut Back,
    /// What it takes of the arena ([`takes`]).
    takes: u32,
    /// The alignment that it was asked for with.
    align: u32,
}

// Every block has room for one, at an alignment that fits ([`roomy`]), and
// that is no more than the smallest block of `rlsf` has behind its header.
const _: () = assert!(size_of::<Back>() == rlsf::GRANULARITY / 2);
const _: () = assert!(align_of::<Back>() <= rlsf::GRANULARITY / 2);
// `takes` and `align` fit in 32 bits.
const _: () = assert!(LARGEST <= u32::MAX as usize);

/// The layout that a block is really asked for with: one with room for a
/// [`Back`]. It takes as much of the arena as `layout` does.
fn roomy(layout: Layout) -> Option<Layout> {
    let size = layout.size().max(size_of::<Back>());
    let align = layout.align().max(align_of::<Back>());
    Layout::from_size_align(size, align).ok()
}

/// One arena, less its memory.
struct Part {
    lists: UnsafeCell<Lists>,
    /// The thread it belongs to, or 0 for none yet. It is written once.
    owner: AtomicU64,
    /// Where the heap was when the thread took it, as in [`super::Arena`].
    home: AtomicUsize,
    /// The blocks that other threads freed, the last one first.
    back: AtomicPtr<Back>,
    /// What its blocks take now, less those of `back`, and the most that
    /// they ever took. Only the owner writes them.
    used: AtomicUsize,
    most: AtomicUsize,
}

impl Part {
    const fn new() -> Self {
        Self {
            lists: UnsafeCell::new(Lists::new()),
            owner: AtomicU64::new(0),
            home: AtomicUsize::new(0),
            back: AtomicPtr::new(null_mut()),
            used: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
        }
    }
}

#[repr(C, align(4096))]
struct Memory<const TOTAL: usize>(UnsafeCell<[u8; TOTAL]>);

/// `N` arenas of the sizes `S`, which are `TOTAL` octets together
/// ([`total`]; module docs). It is for a `static`: one that has moved since
/// a thread took an arena gives that thread nothing.
pub struct Crossing<T, S, const N: usize, const TOTAL: usize> {
    memory: Memory<TOTAL>,
    parts: [Part; N],
    types: PhantomData<fn() -> (T, S)>,
}

// SAFETY: an arena's lists, and the memory in it that no live block has, are
// reached only by the thread whose number is in `owner`, which is set once,
// by that thread. `Threads` promises that no other live thread has the
// number. A freed block's `Back` is reached by the thread that frees it until
// its push, and by the owner after it took the list: the push releases it,
// and the owner acquires it. Everything else is atomic.
unsafe impl<T: Threads, S: Sizes<N>, const N: usize, const TOTAL: usize> Sync
    for Crossing<T, S, N, TOTAL>
{
}

impl<T: Threads, S: Sizes<N>, const N: usize, const TOTAL: usize> Crossing<T, S, N, TOTAL> {
    #[expect(clippy::indexing_slicing, reason = "it fails at compile time")]
    const FITS: () = {
        let mut i = 0;
        while i < N {
            let n = S::OCTETS[i];
            assert!(n > 0 && n.is_multiple_of(PAGE) && n <= LARGEST);
            i += 1;
        }
        assert!(TOTAL == total::<S, N>());
    };

    /// Empty arenas. All of it is zeros.
    #[expect(clippy::new_without_default, reason = "for statics alone")]
    pub const fn new() -> Self {
        // Evaluated here, so that wrong sizes don't compile.
        let () = Self::FITS;
        Self {
            memory: Memory(UnsafeCell::new([0; TOTAL])),
            parts: [const { Part::new() }; N],
            types: PhantomData,
        }
    }

    /// Takes the arena `arena` for the calling thread, which has it from
    /// then on, and writes every page of it, so that none is missing later.
    /// True if the thread has it now, or had it already. False if another
    /// thread has it, if this one has another arena, or if there is none of
    /// that number.
    pub fn claim(&self, arena: usize) -> bool {
        let me = T::current();
        if let Some(has) = self.own(me) {
            return has == arena;
        }
        let (Some(part), Some(&len)) = (self.parts.get(arena), S::OCTETS.get(arena)) else {
            return false;
        };
        if me == 0 {
            return false;
        }
        let owner = &part.owner;
        let taken = owner.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire);
        if taken.is_err() {
            return false;
        }
        let at = self.memory.0.get().cast::<u8>();
        part.home.store(at.addr(), Ordering::Relaxed);
        let start = before::<S, N>(arena);
        // SAFETY: `FITS` has the arenas side by side within the memory, so
        // these octets are this arena's alone. It is the calling thread's
        // from here on, and nobody had it before, so nothing else refers to
        // the lists or these octets. They are never null, and live as long
        // as the lists do: both are in `self`, and the lists aren't used
        // again if it moves (`home`).
        unsafe {
            let first = at.add(start);
            for page in (0..len).step_by(PAGE) {
                first.add(page).write_volatile(0);
            }
            let memory = core::ptr::slice_from_raw_parts_mut(first, len);
            (*part.lists.get()).insert_free_block_ptr(NonNull::new_unchecked(memory));
        }
        true
    }

    /// The arena of the thread with this number.
    fn own(&self, thread: u64) -> Option<usize> {
        if thread == 0 {
            return None;
        }
        let home = self.memory.0.get().addr();
        self.parts.iter().position(|p| {
            p.owner.load(Ordering::Acquire) == thread && p.home.load(Ordering::Relaxed) == home
        })
    }

    /// The arena that this address is in.
    fn arena_of(&self, address: usize) -> Option<usize> {
        self.addresses().iter().position(|a| a.contains(&address))
    }

    /// The addresses of each arena's memory.
    pub fn addresses(&self) -> [Range<usize>; N] {
        let at = self.memory.0.get().addr();
        core::array::from_fn(|i| at + before::<S, N>(i)..at + before::<S, N>(i + 1))
    }

    /// What the blocks of an arena take at most ([`takes`]), those included
    /// that others freed and its thread hasn't taken back yet. 0 for one that
    /// there isn't.
    pub fn used(&self, arena: usize) -> usize {
        let part = self.parts.get(arena);
        part.map_or(0, |p| p.used.load(Ordering::Relaxed))
    }

    /// The most that they ever took.
    pub fn most(&self, arena: usize) -> usize {
        let part = self.parts.get(arena);
        part.map_or(0, |p| p.most.load(Ordering::Relaxed))
    }

    /// Takes back what other threads freed of the calling thread's arena.
    pub fn collect(&self) {
        if let Some(part) = self.own(T::current()).and_then(|a| self.parts.get(a)) {
            // SAFETY: the arena is the calling thread's.
            unsafe { Self::take_back(part) };
        }
    }

    /// # Safety
    ///
    /// The arena belongs to the calling thread.
    unsafe fn take_back(part: &Part) {
        if part.back.load(Ordering::Relaxed).is_null() {
            return;
        }
        // Acquires what each push released: a push that comes after another
        // goes on with that one's release.
        let mut next = part.back.swap(null_mut(), Ordering::Acquire);
        while !next.is_null() {
            // SAFETY: `give_back` wrote it, before it pushed the block, and
            // nobody but this thread has had the block since.
            let back = unsafe { next.read() };
            // SAFETY: the arena is the calling thread's, and the block is
            // one of it, which has been freed and isn't on the list any
            // more.
            unsafe { Self::free(part, next.cast(), back.takes, back.align) };
            next = back.next;
        }
    }

    /// Frees a block in its arena's lists.
    ///
    /// # Safety
    ///
    /// The arena belongs to the calling thread. `ptr` is a block of it that
    /// nobody uses any more, asked for with this alignment.
    unsafe fn free(part: &Part, ptr: *mut u8, takes: u32, align: u32) {
        // SAFETY: only the calling thread reaches the lists, and no call here
        // is made inside another. A block's address isn't null.
        unsafe {
            (*part.lists.get()).deallocate(NonNull::new_unchecked(ptr), align as usize);
        }
        let used = part.used.load(Ordering::Relaxed);
        part.used.store(used - takes as usize, Ordering::Relaxed);
    }

    /// Leaves a block for its arena's thread.
    ///
    /// # Safety
    ///
    /// `at` is a block of this arena that nobody uses any more, asked for
    /// with a [`roomy`] layout, and may be written.
    unsafe fn give_back(part: &Part, at: *mut Back, takes: u32, align: u32) {
        let mut next = part.back.load(Ordering::Relaxed);
        loop {
            // SAFETY: the caller's promise: the block has room for this, at
            // its alignment. It isn't on the list before the exchange below
            // succeeds, so nobody else reads it yet.
            unsafe { at.write(Back { next, takes, align }) };
            let pushed =
                part.back
                    .compare_exchange_weak(next, at, Ordering::Release, Ordering::Relaxed);
            match pushed {
                Ok(_) => return,
                Err(now) => next = now,
            }
        }
    }
}

// SAFETY: a block comes from rlsf's lists over memory that no other arena
// shares, for a layout that is no less than the one asked for, and stays
// valid until it is freed, as long as this value is there and stays in its
// place, as a static does. No method unwinds: rlsf's never panic, and
// `misuse` ends the process.
unsafe impl<T: Threads, S: Sizes<N>, const N: usize, const TOTAL: usize> GlobalAlloc
    for Crossing<T, S, N, TOTAL>
{
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let own = self.own(T::current()).and_then(|a| self.parts.get(a));
        let (Some(part), Some(layout)) = (own, roomy(layout)) else {
            return null_mut();
        };
        // SAFETY: the arena is the calling thread's, so nobody else reaches
        // the lists, and no call here is made inside another.
        let block = unsafe {
            Self::take_back(part);
            (*part.lists.get()).allocate(layout)
        };
        let Some(block) = block else {
            return null_mut();
        };
        let used = part.used.load(Ordering::Relaxed) + takes(layout);
        part.used.store(used, Ordering::Relaxed);
        if used > part.most.load(Ordering::Relaxed) {
            part.most.store(used, Ordering::Relaxed);
        }
        block.as_ptr()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let arena = self.arena_of(ptr.addr());
        let part = arena.and_then(|a| self.parts.get(a));
        // A block of an arena that nobody has was never given out here, and
        // neither was one with a layout that `alloc` refuses.
        let part = part.filter(|p| p.owner.load(Ordering::Acquire) != 0);
        let (Some(part), Some(layout)) = (part, roomy(layout)) else {
            misuse()
        };
        // Both are at most `LARGEST`, since the block was in an arena.
        let (takes, align) = (takes(layout) as u32, layout.align() as u32);
        // SAFETY: the caller gives a live block, which came from this arena
        // with the same layout, and which nobody uses any more. `at` is the
        // block's address with the provenance of the whole memory: the
        // caller's pointer may be good for the caller's own octets alone.
        unsafe {
            let base = self.memory.0.get().cast::<u8>();
            let at = base.add(ptr.addr() - base.addr());
            if self.own(T::current()) == arena {
                Self::take_back(part);
                Self::free(part, at, takes, align);
            } else {
                Self::give_back(part, at.cast(), takes, align);
            }
        }
    }
}
