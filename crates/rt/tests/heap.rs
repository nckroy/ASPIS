// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clearing allocator (`aspis_rt::heap`; ADR 0069, rule 5): what is in
//! a block when the allocator under it gets it back, and the two arenas.
//! `heap_key.rs` looks for a real key's primes.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::process::Command;
use std::ptr::NonNull;

use aspis_rt::heap::{Arenas, Clearing, Counted, Heap, ThreadPointer, Threads, takes};

/// An allocator that keeps every block it is given back, and never lets
/// anybody have it again, so a test can look at what was left in it. It
/// fills a fresh block with 0xee, and fails after `room` octets.
struct Keeps {
    freed: RefCell<Vec<(NonNull<u8>, Layout)>>,
    room: Cell<usize>,
}

impl Keeps {
    fn new() -> Self {
        Self {
            freed: RefCell::new(Vec::new()),
            room: Cell::new(usize::MAX),
        }
    }

    /// The octets of every block it was given back.
    fn left(&self) -> Vec<Vec<u8>> {
        let freed = self.freed.borrow();
        freed
            .iter()
            // SAFETY: the block is still the system's, and nobody else has
            // it.
            .map(|(p, l)| unsafe { std::slice::from_raw_parts(p.as_ptr(), l.size()) }.to_vec())
            .collect()
    }
}

// SAFETY: blocks come from the system's allocator and are never reused.
unsafe impl GlobalAlloc for Keeps {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if self.room.get() < layout.size() {
            return std::ptr::null_mut();
        }
        self.room.set(self.room.get() - layout.size());
        // SAFETY: the caller's promise, but for a size of 0.
        unsafe {
            let p = System
                .alloc(Layout::from_size_align(layout.size().max(1), layout.align()).unwrap());
            p.write_bytes(0xee, layout.size());
            p
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.freed
            .borrow_mut()
            .push((NonNull::new(ptr).unwrap(), layout));
    }

    unsafe fn realloc(&self, _: *mut u8, _: Layout, _: usize) -> *mut u8 {
        panic!("a realloc was forwarded")
    }

    unsafe fn alloc_zeroed(&self, _: Layout) -> *mut u8 {
        panic!("an alloc_zeroed was forwarded")
    }
}

fn layout(size: usize, align: usize) -> Layout {
    Layout::from_size_align(size, align).unwrap()
}

/// Writes a pattern without a zero octet over a block.
fn fill(p: *mut u8, len: usize, seed: u8) {
    for i in 0..len {
        // SAFETY: the test's own live block of at least `len` octets.
        unsafe { p.add(i).write((i as u8).wrapping_add(seed) | 1) };
    }
}

fn holds(p: *mut u8, len: usize, seed: u8) -> bool {
    // SAFETY: as in `fill`, which wrote the octets.
    (0..len).all(|i| unsafe { p.add(i).read() } == (i as u8).wrapping_add(seed) | 1)
}

#[test]
fn a_freed_block_holds_only_zeros() {
    let h = Clearing::new(Keeps::new());
    for align in [1, 2, 4, 8, 16, 64, 4096] {
        for size in [0, 1, 7, 8, 9, 15, 16, 17, 416, 2350, 4095, 4096, 5000] {
            // SAFETY: each block is live from `alloc` to `dealloc`, and
            // `Keeps` takes a size of 0.
            unsafe {
                let p = h.alloc(layout(size, align));
                fill(p, size, 3);
                h.dealloc(p, layout(size, align));
            }
        }
    }
    let left = h.inner().left();
    assert_eq!(left.len(), 7 * 13);
    assert!(left.iter().flatten().all(|b| *b == 0));
}

#[test]
fn a_block_that_starts_at_an_odd_address_is_cleared_whole() {
    // An allocator may give any address for an alignment of 1. The octets
    // on either side aren't the block's.
    struct Odd;
    // SAFETY: for this test alone, which gives every block back once.
    unsafe impl GlobalAlloc for Odd {
        unsafe fn alloc(&self, _: Layout) -> *mut u8 {
            std::ptr::null_mut()
        }
        unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
    }
    for start in 0..9 {
        for size in 0..40 {
            let mut room = [0xaau8; 64];
            // SAFETY: the range is inside `room`.
            unsafe {
                let p = room.as_mut_ptr().add(start);
                Clearing::new(Odd).dealloc(p, layout(size, 1));
            }
            for (i, b) in room.iter().enumerate() {
                let inside = (start..start + size).contains(&i);
                assert_eq!(*b, if inside { 0 } else { 0xaa }, "{start} {size} {i}");
            }
        }
    }
}

#[test]
fn a_block_that_grows_or_shrinks_leaves_nothing_behind() {
    let h = Clearing::new(Keeps::new());
    for (n, (old, new)) in [(100, 1000), (1000, 100), (64, 64), (1, 4096), (4096, 1)]
        .into_iter()
        .enumerate()
    {
        // SAFETY: a live block each time, with its layout.
        unsafe {
            let p = h.alloc(layout(old, 16));
            fill(p, old, 5);
            let q = h.realloc(p, layout(old, 16), new);
            assert_ne!(p, q);
            assert!(holds(q, old.min(new), 5));
            assert_eq!(h.inner().left().len(), 2 * n + 1);
            h.dealloc(q, layout(new, 16));
        }
    }
    assert!(h.inner().left().iter().flatten().all(|b| *b == 0));
}

#[test]
fn a_block_that_cant_grow_stays_as_it_was() {
    let h = Clearing::new(Keeps::new());
    // SAFETY: a live block, which a failed `realloc` leaves live.
    unsafe {
        let p = h.alloc(layout(100, 8));
        fill(p, 100, 7);
        h.inner().room.set(50);
        assert!(h.realloc(p, layout(100, 8), 200).is_null());
        assert!(holds(p, 100, 7));
        assert!(h.alloc_zeroed(layout(100, 8)).is_null());
        assert!(h.inner().left().is_empty());
    }
}

#[test]
fn a_zeroed_block_is_zero_whatever_was_there() {
    let h = Clearing::new(Keeps::new());
    // SAFETY: a live block of 333 octets.
    unsafe {
        let p = h.alloc_zeroed(layout(333, 8));
        assert!((0..333).all(|i| p.add(i).read() == 0));
    }
}

thread_local! {
    static WHO: Cell<u64> = const { Cell::new(1) };
}

/// Threads as a test says: the number it set last.
struct Said;
// SAFETY: each test below uses its own arenas on one thread, and only acts
// as if it were several, one after the other.
unsafe impl Threads for Said {
    fn current() -> u64 {
        WHO.get()
    }
}

/// Arenas of a test's own, which never move.
fn arenas<const M: usize, const S: usize>() -> &'static Clearing<Arenas<Said, M, S>> {
    Box::leak(Box::new(Clearing::new(Arenas::new())))
}

/// Which arena the block is in.
fn arena_of<const M: usize, const S: usize>(h: &Clearing<Arenas<Said, M, S>>, p: *mut u8) -> usize {
    let [main, second] = h.inner().addresses();
    match (main.contains(&p.addr()), second.contains(&p.addr())) {
        (true, false) => 0,
        (false, true) => 1,
        _ => panic!("the block is in neither arena, or in both"),
    }
}

#[test]
fn each_thread_has_its_arena_and_a_third_has_none() {
    let h = arenas::<65536, 16384>();
    let l = layout(100, 8);
    // SAFETY: live blocks, freed by the thread that made them.
    unsafe {
        WHO.set(7);
        let a = h.alloc(l);
        WHO.set(9);
        assert_eq!(h.inner().claim(), Some(1));
        let b = h.alloc(l);
        WHO.set(11);
        assert_eq!(h.inner().claim(), None);
        assert!(h.alloc(l).is_null());
        assert!(h.alloc_zeroed(l).is_null());
        // A thread without a number gets nothing either.
        WHO.set(0);
        assert!(h.alloc(l).is_null());
        assert_eq!((arena_of(h, a), arena_of(h, b)), (0, 1));
        WHO.set(9);
        h.dealloc(b, l);
        WHO.set(7);
        assert_eq!(h.inner().claim(), Some(0));
        h.dealloc(a, l);
    }
}

#[test]
fn a_full_arena_fails_and_recovers_and_leaves_the_other_alone() {
    let h = arenas::<65536, 16384>();
    let l = layout(1000, 8);
    // SAFETY: live blocks, each freed once by its thread.
    unsafe {
        for (who, at_least) in [(1, 55), (2, 12)] {
            WHO.set(who);
            // Twice: what is freed can be had again, all of it.
            let mut counts = [0; 2];
            for count in &mut counts {
                let mut live = Vec::new();
                // Bounded: an arena can't hold more than this.
                for _ in 0..=65 {
                    let p = h.alloc(l);
                    if p.is_null() {
                        break;
                    }
                    fill(p, 1000, 9);
                    live.push(p);
                }
                assert!((at_least..=65).contains(&live.len()), "{}", live.len());
                *count = live.len();
                for p in live {
                    assert!(holds(p, 1000, 9));
                    h.dealloc(p, l);
                }
            }
            assert_eq!(counts[0], counts[1]);
            // Too much for any arena.
            assert!(h.alloc(layout(1 << 30, 8)).is_null());
        }
    }
}

#[test]
fn every_alignment_to_a_page_and_a_size_of_zero() {
    let h = arenas::<131072, 4096>();
    WHO.set(1);
    // SAFETY: live blocks, each freed once.
    unsafe {
        let mut live = Vec::new();
        for bits in 0..=12 {
            for size in [0, 1, 100, 4096] {
                let l = layout(size, 1 << bits);
                let p = h.alloc(l);
                assert!(!p.is_null() && p.addr().is_multiple_of(1 << bits), "{l:?}");
                fill(p, size, bits);
                live.push((p, l, bits));
            }
        }
        for (p, l, seed) in live {
            assert!(holds(p, l.size(), seed), "{l:?}");
            h.dealloc(p, l);
        }
    }
}

/// Blocks lie behind each other in a fresh arena, so an address says how much
/// the block before it took.
#[test]
fn a_block_takes_as_much_as_it_says() {
    let h = arenas::<262144, 4096>();
    WHO.set(1);
    let after = |l: Layout| {
        // SAFETY: two blocks of the test's own, which it never uses.
        let [one, two] = [l, layout(1, 1)].map(|l| unsafe { h.alloc(l) });
        assert!(!one.is_null() && !two.is_null(), "{l:?}");
        // SAFETY: they are live, and freed once.
        unsafe {
            h.dealloc(two, layout(1, 1));
            h.dealloc(one, l);
        }
        two.addr() - one.addr()
    };
    for size in (0..200).chain([1000, 4096, 65_536]) {
        for align in [1, 8, 16] {
            let l = layout(size, align);
            assert_eq!(after(l), takes(l), "{l:?}");
        }
        // Some of what is before such a block may be its own too.
        for align in [32, 64, 128] {
            let l = layout(size, align);
            let header = takes(l) - size.div_ceil(32) * 32;
            assert!(after(l) <= takes(l) && header <= align.max(32), "{l:?}");
        }
    }
}

/// xorshift64*, so that a seed repeats its run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// How often `mark` is in what an arena holds. Every live block of the runs
/// below is made of it.
fn marks(h: &Clearing<Arenas<Said, 262144, 65536>>, arena: usize, mark: &[u8; 8]) -> usize {
    let range = h.inner().addresses()[arena].clone();
    let base = std::ptr::with_exposed_provenance::<u8>(range.start);
    // SAFETY: the arena's own memory, all of it written since the static's
    // start, and nobody writes it during the call.
    let octets = unsafe { std::slice::from_raw_parts(base, range.len()) };
    octets.windows(8).filter(|w| w == mark).count()
}

#[test]
fn seeded_runs_keep_live_blocks_whole_and_dead_ones_empty() {
    const MARK: [u8; 8] = *b"\xc3SECRET\xa5";
    for seed in 1..=4u64 {
        let h = arenas::<262144, 65536>();
        let mut r = Random(seed * 0x9e37_79b9);
        let mut live: [Vec<(*mut u8, Layout, u8)>; 2] = [Vec::new(), Vec::new()];
        let mut failed = 0;
        WHO.set(1);
        h.inner().claim();
        for op in 0..10_000 {
            let t = r.below(2);
            WHO.set(1 + t as u64);
            // SAFETY: `live` holds each block with its layout until it is
            // freed or moves, and each arena's are used by its thread.
            unsafe {
                let blocks = &mut live[t];
                match r.below(5) {
                    0 | 1 => {
                        let most = if r.below(8) == 0 { 20_000 } else { 600 };
                        let size = r.below(most);
                        let l = layout(size, 1 << r.below(13));
                        let zeroed = r.below(2) == 0;
                        let p = if zeroed {
                            h.alloc_zeroed(l)
                        } else {
                            h.alloc(l)
                        };
                        if p.is_null() {
                            failed += 1;
                        } else {
                            assert_eq!(arena_of(h, p), t);
                            assert_eq!(p.addr() % l.align(), 0);
                            assert!(!zeroed || (0..size).all(|i| p.add(i).read() == 0));
                            stamp(p, size, &MARK, op as u8);
                            blocks.push((p, l, op as u8));
                        }
                    }
                    2 if !blocks.is_empty() => {
                        let i = r.below(blocks.len());
                        let (p, l, tag) = blocks[i];
                        let new = 1 + r.below(2000);
                        let q = h.realloc(p, l, new);
                        if q.is_null() {
                            failed += 1;
                        } else {
                            assert!(stamped(q, l.size().min(new), &MARK, tag));
                            stamp(q, new, &MARK, tag);
                            blocks[i] = (q, layout(new, l.align()), tag);
                        }
                    }
                    _ if !blocks.is_empty() => {
                        let (p, l, tag) = blocks.swap_remove(r.below(blocks.len()));
                        assert!(stamped(p, l.size(), &MARK, tag), "seed {seed}, {op}");
                        h.dealloc(p, l);
                    }
                    _ => {}
                }
            }
            if op % 500 == 0 {
                for (t, blocks) in live.iter().enumerate() {
                    let want: usize = blocks.iter().map(|(_, l, _)| (l.size() + 1) / 9).sum();
                    assert_eq!(marks(h, t, &MARK), want, "seed {seed}, {op}");
                }
            }
        }
        assert!(failed > 0, "the arenas never filled");
        for (t, blocks) in live.into_iter().enumerate() {
            WHO.set(1 + t as u64);
            for (p, l, _) in blocks {
                // SAFETY: as above.
                unsafe { h.dealloc(p, l) };
            }
            assert_eq!(marks(h, t, &MARK), 0);
        }
    }
}

/// Fills a block with the mark and a tag, over and over: one whole mark in
/// each 9 octets.
fn stamp(p: *mut u8, len: usize, mark: &[u8; 8], tag: u8) {
    for i in 0..len {
        let b = mark.get(i % 9).copied().unwrap_or(tag);
        // SAFETY: the caller's live block.
        unsafe { p.add(i).write(b) };
    }
}

fn stamped(p: *mut u8, len: usize, mark: &[u8; 8], tag: u8) -> bool {
    // SAFETY: the caller's live block, which `stamp` filled.
    (0..len).all(|i| unsafe { p.add(i).read() } == mark.get(i % 9).copied().unwrap_or(tag))
}

/// Real threads, told apart by their thread pointers.
static HEAP: Heap<65536, 65536> = Heap::new(Arenas::new());

/// Set in the runs that must end themselves.
const FREES_ANOTHERS: &str = "ASPIS_RT_HEAP_FREES";

#[test]
fn a_thread_that_frees_anothers_block_ends_the_process() {
    let l = layout(64, 8);
    let case = std::env::var(FREES_ANOTHERS);
    // SAFETY: a live block. What the child process does with it is the
    // mistake that must end it.
    unsafe {
        let p = HEAP.alloc(l);
        let theirs = std::thread::spawn(move || HEAP.alloc(l).expose_provenance());
        let theirs = std::ptr::with_exposed_provenance_mut::<u8>(theirs.join().unwrap());
        let [main, second] = HEAP.inner().addresses();
        assert!(main.contains(&p.addr()) && second.contains(&theirs.addr()));
        match case.as_deref() {
            Ok("theirs") => HEAP.dealloc(theirs, l),
            Ok("ours") => {
                let p = p.expose_provenance();
                let _ = std::thread::spawn(move || {
                    HEAP.dealloc(std::ptr::with_exposed_provenance_mut(p), l);
                })
                .join();
            }
            Ok(_) => HEAP.dealloc(Box::leak(Box::new([0u8; 64])).as_mut_ptr(), l),
            Err(_) => {
                HEAP.dealloc(p, l);
                for case in ["theirs", "ours", "nobodys"] {
                    ends_itself(case);
                }
            }
        }
    }
}

/// Runs the test above in a process of its own, and expects that process to
/// abort.
fn ends_itself(case: &str) {
    use std::os::unix::process::ExitStatusExt;
    let name = "a_thread_that_frees_anothers_block_ends_the_process";
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env(FREES_ANOTHERS, case)
        .output()
        .unwrap();
    const SIGABRT: i32 = 6;
    assert_eq!(out.status.signal(), Some(SIGABRT), "{case}: {out:?}");
}

#[test]
fn arenas_that_moved_give_out_nothing() {
    let mut first: Arenas<ThreadPointer, 4096, 4096> = Arenas::new();
    let l = layout(16, 8);
    // SAFETY: the block isn't used after its arenas move.
    unsafe { assert!(!first.alloc(l).is_null()) };
    let mut moved = Arenas::new();
    std::mem::swap(&mut first, &mut moved);
    // SAFETY: a null answer is no block. The second arena is still fresh.
    let p = unsafe { moved.alloc(l) };
    assert!(p.is_null() || moved.addresses()[1].contains(&p.addr()));
}

/// The size of the policy engine's heap (C26a).
const LARGE: usize = 24 << 20;
/// Its real one, so in a static: it is too large for a stack.
static LARGE_HEAP: Heap<LARGE, 0> = Heap::new(Arenas::new());

/// The lists reach past 2 MiB, and an arena of 24 MiB is in one piece: the
/// largest block it can meet has 23 MiB with its header (`Lists`).
#[test]
fn a_large_arena_gives_out_large_blocks() {
    const LARGEST: usize = LARGE - (1 << 20) - 16;
    // SAFETY: live blocks, each freed once, by the thread that made them.
    // The ends of a block are inside it.
    unsafe {
        // The parser's stack at 2,000 open brackets, and one of 3 MB, both
        // at once. Then the largest, twice: what was freed has joined.
        let [a, b] = [2_637_824, 3_000_000].map(|n| (LARGE_HEAP.alloc(layout(n, 8)), n));
        for (p, n) in [a, b] {
            assert!(!p.is_null(), "{n}");
            p.write(1);
            p.add(n - 1).write(1);
        }
        for (p, n) in [a, b] {
            LARGE_HEAP.dealloc(p, layout(n, 8));
        }
        for _ in 0..2 {
            let p = LARGE_HEAP.alloc(layout(LARGEST, 8));
            assert!(!p.is_null());
            assert_eq!((p.read(), p.add(LARGEST - 1).read()), (0, 0));
            p.add(LARGEST - 1).write(1);
            LARGE_HEAP.dealloc(p, layout(LARGEST, 8));
        }
        assert!(LARGE_HEAP.alloc(layout(LARGEST + 1, 8)).is_null());
    }
}

/// The count goes up and down with the blocks, and keeps the most: both
/// blocks of a resize are there at once.
#[test]
fn a_counted_heap_knows_its_highest_use() {
    let heap = Clearing::new(Counted::new(Arenas::<ThreadPointer, 4096, 0>::new()));
    let count = heap.inner();
    let (a, b) = (layout(100, 8), layout(200, 8));
    // SAFETY: live blocks, each freed once, with the layout it has by then.
    unsafe {
        let p = heap.alloc(a);
        assert_eq!((count.now(), count.most()), (takes(a), takes(a)));
        let p = heap.realloc(p, a, b.size());
        assert_eq!((count.now(), count.most()), (takes(b), takes(a) + takes(b)));
        assert_eq!(count.freed(), a.size());
        assert_eq!(count.start(), takes(b));
        assert_eq!(count.most(), takes(b));
        // What isn't given out isn't counted.
        assert!(heap.alloc(layout(1 << 20, 8)).is_null());
        heap.dealloc(p, b);
        assert_eq!((count.now(), count.most()), (0, takes(b)));
        assert_eq!(count.freed(), a.size() + b.size());
    }
}
