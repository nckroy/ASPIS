// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A global allocator that clears each block before it frees it (ADR 0069,
//! rule 5), for a process that holds a composite private key; feature
//! `heap`.
//!
//! The rsa crate leaves copies of secrets in heap memory that it has freed,
//! a prime of every dropped key among them, and `aspis-crypto` can't clear
//! those. So the allocator does: [`Clearing`] writes zeros over a whole
//! block before the allocator under it gets it back. It never lets that
//! allocator resize a block, since a block that moves leaves its octets
//! behind.
//!
//! Under it is [`Arenas`]: two arenas, one for each of at most two threads,
//! each over `rlsf`'s two-level segregated fit, whose every operation takes
//! constant time. **There is no lock.** A thread with little processor time
//! would otherwise keep the lock for most of its period, with the other
//! waiting. Instead:
//!
//! - a thread takes the first arena that nobody has when it first allocates
//!   or calls [`Arenas::claim`], and keeps it for as long as the process
//!   lives. **So the main thread claims its arena before it starts the
//!   second thread;**
//! - a third thread gets no memory ([`crossing`] has more arenas);
//! - a block is freed in the arena that its address is in. A thread that
//!   frees another's block ends the process, so no heap object may pass
//!   from one thread to the other. In [`crossing`]'s arenas it may.
//!
//! The arenas' memory is part of the static, so a program that is loaded
//! has its heap. Allocation fails when the thread's arena is full, and that
//! ends the process. An arena can have blocks of nearly its own size, up to
//! 32 MiB: past that it is cut into pieces that never join.
//!
//! ```ignore
//! #[global_allocator]
//! static HEAP: aspis_rt::heap::Heap<{ 512 << 10 }, { 256 << 10 }> =
//!     aspis_rt::heap::Heap::new(aspis_rt::heap::Arenas::new());
//! ```

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::Range;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, compiler_fence};

pub mod crossing;
pub mod given;

/// The allocator of a program with at most two threads that use the heap:
/// the first one's arena has `MAIN` octets, and the second's `SECOND`.
pub type Heap<const MAIN: usize, const SECOND: usize> =
    Clearing<Arenas<ThreadPointer, MAIN, SECOND>>;

/// Clears every block before `A` gets it back (module docs).
pub struct Clearing<A>(A);

impl<A> Clearing<A> {
    /// Clears what `inner` is given back.
    pub const fn new(inner: A) -> Self {
        Self(inner)
    }

    /// The allocator under it.
    pub const fn inner(&self) -> &A {
        &self.0
    }
}

// SAFETY: every block comes from `A` and goes back to it, with the layout it
// was given out with. `A` is a `GlobalAlloc`, so its blocks are valid for
// their layouts. No method here unwinds unless `A` does.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Clearing<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's promise, passed on.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller gives a live block of `layout.size()` octets,
        // which nobody uses any more.
        unsafe {
            clear(ptr, layout.size());
            self.0.dealloc(ptr, layout);
        }
    }

    /// Cleared here, whatever `A` says about its fresh blocks.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's promise, passed on.
        let p = unsafe { self.0.alloc(layout) };
        if !p.is_null() {
            // SAFETY: the block just made is valid for writes of its size.
            unsafe { p.write_bytes(0, layout.size()) };
        }
        p
    }

    /// Always a new block, and the old one cleared. `A` never resizes one:
    /// it might move the octets, or cut off a tail, and clear neither.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller promises a nonzero size that doesn't overflow
        // when rounded up to the alignment, which is `layout`'s own.
        let new = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: as `alloc`.
        let p = unsafe { self.0.alloc(new) };
        if !p.is_null() {
            // SAFETY: two live blocks of `A`'s, so apart from each other,
            // each at least as long as the shorter; then the old block is
            // given back, as in `dealloc`.
            unsafe {
                p.copy_from_nonoverlapping(ptr, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
        }
        p
    }
}

/// Writes zeros over `len` octets from `ptr`, which the compiler can't
/// leave out: the writes are volatile, and the fence keeps them before
/// whatever comes after.
///
/// # Safety
///
/// The octets are valid for writes, and nobody else reads or writes them
/// meanwhile.
unsafe fn clear(ptr: *mut u8, len: usize) {
    const WORD: usize = size_of::<u64>();
    let head = ptr.align_offset(WORD).min(len);
    let words = (len - head) / WORD;
    // SAFETY: every write is inside the `len` octets, and the words start
    // at the first aligned octet.
    unsafe {
        for i in 0..head {
            ptr.add(i).write_volatile(0);
        }
        let first = ptr.add(head).cast::<u64>();
        for i in 0..words {
            first.add(i).write_volatile(0);
        }
        for i in head + words * WORD..len {
            ptr.add(i).write_volatile(0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// How the arenas tell threads apart.
///
/// # Safety
///
/// `current` gives each thread that is alive a number of its own, never 0
/// and always the same: two threads with one number would share an arena
/// without a lock. It doesn't allocate, and doesn't unwind.
pub unsafe trait Threads {
    /// The calling thread's number.
    fn current() -> u64;
}

/// Threads told apart by their thread pointers. Each points at the thread's
/// own control block, which the runtime makes ([`crate::start`],
/// [`crate::thread`]). On a host, a per-thread variable's address stands for
/// it.
pub struct ThreadPointer;

// SAFETY: the runtime gives every thread a control block of its own before
// any of the program's code runs on it, and nothing changes TPIDR_EL0 after
// that (`crate::buffer`). On a host, a per-thread variable that lives as long
// as its thread has an address of its own, and needs no destructor.
unsafe impl Threads for ThreadPointer {
    #[cfg(target_os = "none")]
    fn current() -> u64 {
        let tp: u64;
        // SAFETY: reads TPIDR_EL0, which EL0 may read; it touches no
        // memory.
        unsafe {
            core::arch::asm!("mrs {tp}, tpidr_el0", tp = out(reg) tp,
                options(nomem, nostack, preserves_flags))
        };
        tp
    }

    #[cfg(not(target_os = "none"))]
    fn current() -> u64 {
        std::thread_local! {
            static HERE: u64 = const { 0 };
        }
        HERE.with(|h| core::ptr::from_ref(h).addr() as u64)
    }
}

/// The octets that a block takes of an arena, at most, whatever `layout` it
/// was asked for with: for a count of how much of a heap is in use.
///
/// `rlsf` (0.2.3, `Tlsf::allocate`) puts a header of 16 octets before each
/// block, `UsedBlockHdr`, and rounds the two together up to 32 octets,
/// [`rlsf::GRANULARITY`]. If the alignment is 32 octets or more, there is
/// padding between the header and the block, so that both take as much as
/// one more alignment at most.
pub const fn takes(layout: Layout) -> usize {
    let header = if layout.align() < rlsf::GRANULARITY {
        rlsf::GRANULARITY / 2
    } else {
        layout.align()
    };
    let all = layout.size().saturating_add(header);
    all.div_ceil(rlsf::GRANULARITY)
        .saturating_mul(rlsf::GRANULARITY)
}

/// Free lists for blocks below 32 MiB, in sixteenths of each power of two:
/// an arena below that stays in one piece.
///
/// What an arena can meet at most is less than its size, since the lists
/// round a request up to the next sixteenth, and a free block down. An arena
/// of 24 MiB gives out a block of 23 MiB less its header of 16 octets.
type Lists = rlsf::Tlsf<'static, u32, u16, 20, 16>;

/// One thread's memory.
#[repr(C, align(64))]
struct Arena<const N: usize> {
    memory: UnsafeCell<[u8; N]>,
    lists: UnsafeCell<Lists>,
    /// The thread it belongs to, or 0 for none yet. It is written once.
    owner: AtomicU64,
    /// Where the arena was when its thread took it: the lists hold
    /// addresses in it, so one that has moved since is nobody's.
    home: AtomicUsize,
}

impl<const N: usize> Arena<N> {
    const fn new() -> Self {
        Self {
            memory: UnsafeCell::new([0; N]),
            lists: UnsafeCell::new(Lists::new()),
            owner: AtomicU64::new(0),
            home: AtomicUsize::new(0),
        }
    }

    fn belongs_to(&self, thread: u64) -> bool {
        thread != 0
            && self.owner.load(Ordering::Acquire) == thread
            && self.home.load(Ordering::Relaxed) == self.addresses().start
    }

    /// Takes the arena for the calling thread, whose number is `thread`,
    /// if nobody has it.
    fn take(&self, thread: u64) -> bool {
        let free = thread != 0
            && self
                .owner
                .compare_exchange(0, thread, Ordering::AcqRel, Ordering::Acquire)
                .is_ok();
        if free {
            self.home.store(self.addresses().start, Ordering::Relaxed);
            // SAFETY: the arena is the calling thread's from here on, and
            // nobody had it before, so nothing else refers to the lists or
            // the memory. The memory is never null, and lives as long as
            // the lists do: both are in this arena, and the lists aren't
            // used again if it moves (`home`).
            unsafe {
                let memory = NonNull::new_unchecked(self.memory.get());
                (*self.lists.get()).insert_free_block_ptr(memory);
            }
        }
        free
    }

    fn addresses(&self) -> Range<usize> {
        let start = self.memory.get().addr();
        start..start + N
    }

    /// # Safety
    ///
    /// The arena belongs to the calling thread.
    unsafe fn allocate(&self, layout: Layout) -> *mut u8 {
        // SAFETY: only the calling thread reaches the lists, and no call
        // here is made inside another.
        let block = unsafe { (*self.lists.get()).allocate(layout) };
        block.map_or(core::ptr::null_mut(), NonNull::as_ptr)
    }

    /// # Safety
    ///
    /// The arena belongs to the calling thread, and `ptr` is a live block of
    /// it with the alignment `align`.
    unsafe fn free(&self, ptr: *mut u8, align: usize) {
        // SAFETY: as `allocate`; a live block's address isn't null.
        unsafe { (*self.lists.get()).deallocate(NonNull::new_unchecked(ptr), align) }
    }
}

/// Two arenas, each for one thread (module docs). Alone it leaves what was
/// in a block it frees: a program uses it under [`Clearing`].
///
/// It is for a `static`. One that has moved since its first use gives out
/// nothing, and ends the process when a block comes back.
pub struct Arenas<T, const MAIN: usize, const SECOND: usize> {
    main: Arena<MAIN>,
    second: Arena<SECOND>,
    threads: PhantomData<fn() -> T>,
}

// SAFETY: an arena's lists and memory are reached only by the thread whose
// number is in `owner`, which is set once, by that thread. `Threads` promises
// that no other live thread has the number.
unsafe impl<T: Threads, const MAIN: usize, const SECOND: usize> Sync for Arenas<T, MAIN, SECOND> {}

impl<T: Threads, const MAIN: usize, const SECOND: usize> Arenas<T, MAIN, SECOND> {
    /// Two empty arenas. All of it is zeros, so a static takes no room in
    /// the program's file.
    #[expect(clippy::new_without_default, reason = "for statics alone")]
    pub const fn new() -> Self {
        Self {
            main: Arena::new(),
            second: Arena::new(),
            threads: PhantomData,
        }
    }

    /// Takes an arena for the calling thread, if it has none: the first that
    /// nobody has. Gives its number, 0 or 1, or None for a third thread.
    pub fn claim(&self) -> Option<usize> {
        let me = T::current();
        if self.main.belongs_to(me) {
            Some(0)
        } else if self.second.belongs_to(me) {
            Some(1)
        } else if self.main.take(me) {
            Some(0)
        } else if self.second.take(me) {
            Some(1)
        } else {
            None
        }
    }

    /// The addresses of each arena's memory.
    pub fn addresses(&self) -> [Range<usize>; 2] {
        [self.main.addresses(), self.second.addresses()]
    }
}

// SAFETY: a block comes from rlsf's lists over memory that no other arena
// shares, for the layout asked for, and stays valid until it is freed, as
// long as this value is there and stays in its place, as a static does. No
// method unwinds: rlsf's never panic, and `misuse` ends the process.
unsafe impl<T: Threads, const MAIN: usize, const SECOND: usize> GlobalAlloc
    for Arenas<T, MAIN, SECOND>
{
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `claim` says which arena is the calling thread's.
        unsafe {
            match self.claim() {
                Some(0) => self.main.allocate(layout),
                Some(_) => self.second.allocate(layout),
                None => core::ptr::null_mut(),
            }
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let me = T::current();
        // SAFETY: the caller gives a live block. The arena its address is in
        // is the one it came from, and was just seen to be the calling
        // thread's.
        unsafe {
            if self.main.addresses().contains(&ptr.addr()) && self.main.belongs_to(me) {
                self.main.free(ptr, layout.align());
            } else if self.second.addresses().contains(&ptr.addr()) && self.second.belongs_to(me) {
                self.second.free(ptr, layout.align());
            } else {
                misuse()
            }
        }
    }
}

/// Counts what the live blocks of `A` take ([`takes`]), the most that they
/// took at once, and the octets that were given back: to measure a program's
/// heap (C26a, C44). It goes between [`Clearing`], which makes each resized
/// block anew, and `A`.
pub struct Counted<A> {
    inner: A,
    now: AtomicUsize,
    most: AtomicUsize,
    freed: AtomicUsize,
}

impl<A> Counted<A> {
    /// Counts what `inner` gives out.
    pub const fn new(inner: A) -> Self {
        Self {
            inner,
            now: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
            freed: AtomicUsize::new(0),
        }
    }

    /// The octets in use, with each block's header and rounding.
    pub fn now(&self) -> usize {
        self.now.load(Ordering::Relaxed)
    }

    /// The most octets in use at once, since the last [`Self::start`].
    pub fn most(&self) -> usize {
        self.most.load(Ordering::Relaxed)
    }

    /// The octets of all blocks that were given back since the program began,
    /// without headers: what [`Clearing`] has cleared.
    pub fn freed(&self) -> usize {
        self.freed.load(Ordering::Relaxed)
    }

    /// Forgets the most so far, and gives what is in use now.
    pub fn start(&self) -> usize {
        let now = self.now();
        self.most.store(now, Ordering::Relaxed);
        now
    }
}

// SAFETY: every block comes from `A` and goes back to it, with its layout.
// Resizing is `GlobalAlloc`'s own, by these two. Counting doesn't unwind.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Counted<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's promise, passed on.
        let p = unsafe { self.inner.alloc(layout) };
        if !p.is_null() {
            let more = takes(layout);
            let now = self.now.fetch_add(more, Ordering::Relaxed) + more;
            self.most.fetch_max(now, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's promise, passed on.
        unsafe { self.inner.dealloc(ptr, layout) };
        self.now.fetch_sub(takes(layout), Ordering::Relaxed);
        self.freed.fetch_add(layout.size(), Ordering::Relaxed);
    }
}

/// Ends the process: a thread freed a block that isn't its own. Going on
/// would corrupt the other thread's arena, and leaking the block would hide
/// the bug.
#[cold]
fn misuse() -> ! {
    #[cfg(target_os = "none")]
    crate::exit::exit(crate::exit::PANIC);
    #[cfg(not(target_os = "none"))]
    std::process::abort()
}
