// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Runs work on a stack that can be searched afterwards.
//!
//! The work runs on a thread whose stack is the test's own memory, so that it
//! can be read once the thread has ended. It runs below a large frame, which
//! keeps what the thread does at its end away from what is searched.

use std::alloc::{Layout, alloc, dealloc};
use std::collections::HashMap;
use std::ffi::{c_int, c_void};
use std::hint::black_box;

/// The whole stack, and what lies above the frames of interest.
const SIZE: usize = 1 << 20;
const ABOVE: usize = 128 << 10;
/// What the stack holds before it is used.
const PAINT: u8 = 0xA5;

/// At least a `pthread_attr_t` on macOS and Linux, which have 64 octets or
/// fewer.
#[repr(C, align(16))]
struct Attributes([u64; 16]);

unsafe extern "C" {
    fn pthread_attr_init(attr: *mut Attributes) -> c_int;
    fn pthread_attr_setstack(attr: *mut Attributes, low: *mut c_void, size: usize) -> c_int;
    fn pthread_attr_destroy(attr: *mut Attributes) -> c_int;
    fn pthread_create(
        thread: *mut *mut c_void,
        attr: *const Attributes,
        start: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    fn pthread_join(thread: *mut c_void, value: *mut *mut c_void) -> c_int;
}

/// What the thread runs, and where the frame that ran it lay.
struct Job<'a> {
    run: &'a mut dyn FnMut(),
    frame: usize,
}

extern "C" fn start(job: *mut c_void) -> *mut c_void {
    // SAFETY: `on_own_stack` gives a `Job` that outlives the thread, and
    // touches it again only after the join.
    let job = unsafe { &mut *job.cast::<Job<'_>>() };
    below_a_large_frame(job);
    std::ptr::null_mut()
}

#[inline(never)]
fn below_a_large_frame(job: &mut Job<'_>) {
    let mut above = [0u8; ABOVE];
    black_box(&mut above);
    job.frame = above.as_ptr().addr();
    (job.run)();
    black_box(&mut above);
}

/// Runs `run` on a stack of its own. Gives that stack's octets below the
/// large frame, lowest first.
pub fn on_own_stack(mut run: impl FnMut()) -> Vec<u8> {
    let layout = Layout::from_size_align(SIZE, 1 << 16).unwrap();
    let mut job = Job {
        run: &mut run,
        frame: 0,
    };
    // SAFETY: the block is this function's. While the thread runs, it is the
    // thread's stack and nobody else touches it, and it is read only after
    // the join, when every octet has been written. The layout is not empty.
    unsafe {
        let low = alloc(layout);
        assert!(!low.is_null());
        low.write_bytes(PAINT, SIZE);
        let mut attr = Attributes([0; 16]);
        assert_eq!(pthread_attr_init(&mut attr), 0);
        assert_eq!(pthread_attr_setstack(&mut attr, low.cast(), SIZE), 0);
        let mut thread = std::ptr::null_mut();
        let arg = (&raw mut job).cast();
        assert_eq!(pthread_create(&mut thread, &attr, start, arg), 0);
        assert_eq!(pthread_join(thread, std::ptr::null_mut()), 0);
        pthread_attr_destroy(&mut attr);
        let len = job.frame.checked_sub(low.addr()).unwrap();
        assert!((SIZE / 2..SIZE - ABOVE).contains(&len), "{len}");
        let stack = std::slice::from_raw_parts(low, len).to_vec();
        dealloc(low, layout);
        stack
    }
}

/// How far down the stack was used.
pub fn depth(stack: &[u8]) -> usize {
    stack.len() - stack.iter().position(|b| *b != PAINT).unwrap()
}

/// Adds `octets` to what is looked for, in pieces of 16.
pub fn want(wanted: &mut HashMap<[u8; 16], String>, name: &str, octets: &[u8]) {
    for (i, piece) in octets.as_chunks::<16>().0.iter().enumerate() {
        wanted.insert(*piece, format!("{name}, piece {i}"));
    }
}

/// What of `wanted` is among `octets`, sorted.
pub fn found(octets: &[u8], wanted: &HashMap<[u8; 16], String>) -> Vec<String> {
    let mut names: Vec<String> = octets
        .array_windows::<16>()
        .filter_map(|w| wanted.get(w).cloned())
        .collect();
    names.sort();
    names.dedup();
    names
}
