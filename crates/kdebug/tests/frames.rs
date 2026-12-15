// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The panic path's frame walk (`aspis_kdebug::frames`; kernel
//! specification K68) over synthetic stacks: an exception's chain, the
//! panic machinery skipped, and every way a chain can be broken, each of
//! which ends the walk rather than misleading it.

use std::collections::BTreeMap;

use aspis_kdebug::frames::{MAX_FRAMES, MAX_STEPS, Stack, call_site, stack_of, walk};

/// A core's three stacks, as the kernel names them: the boot stack, the
/// entry stack and the emergency stack.
const BOOT: Stack = Stack {
    low: 0xffff_8000_0010_0000,
    high: 0xffff_8000_0011_0000,
};
const ENTRY: Stack = Stack {
    low: 0xffff_c000_0000_1000,
    high: 0xffff_c000_0001_1000,
};
const EMERGENCY: Stack = Stack {
    low: 0xffff_c000_0001_4000,
    high: 0xffff_c000_0001_8000,
};
const STACKS: [Stack; 3] = [BOOT, ENTRY, EMERGENCY];

/// Return addresses in the kernel's text.
fn ret(i: u64) -> u64 {
    0xffff_8000_0004_0000 + 0x100 * i
}

/// Memory: words by address.
#[derive(Default)]
struct Memory(BTreeMap<u64, u64>);

impl Memory {
    /// A frame record at `fp`: the caller's frame pointer, then the
    /// return address.
    fn record(&mut self, fp: u64, next: u64, ret: u64) -> &mut Self {
        self.0.insert(fp, next);
        self.0.insert(fp + 8, ret);
        self
    }

    /// A well-formed chain of `n` records on `stack`, 0x40 apart from
    /// `start`, with return addresses `ret(0)` to `ret(n - 1)`; the last
    /// record's caller frame pointer is 0.
    fn chain(stack: Stack, start: u64, n: u64) -> Self {
        let mut m = Memory::default();
        for i in 0..n {
            let fp = start + 0x40 * i;
            let next = if i + 1 == n { 0 } else { fp + 0x40 };
            assert!(stack.holds(fp, 16));
            m.record(fp, next, ret(i));
        }
        m
    }

    fn read(&self) -> impl FnMut(u64) -> Option<u64> + '_ {
        |at| self.0.get(&at).copied()
    }
}

fn no_skip(_: u64) -> bool {
    false
}

#[test]
fn a_chain_is_walked_to_its_end() {
    let m = Memory::chain(ENTRY, ENTRY.low + 0x100, 5);
    let f = walk(ENTRY.low + 0x100, &STACKS, m.read(), no_skip);
    assert_eq!(f.as_slice(), [0, 1, 2, 3, 4].map(ret));
}

/// A kernel exception: the walk starts at the interrupted code's frame
/// pointer, which the exception record keeps, and finds its callers on
/// the stack the exception was taken on.
#[test]
fn an_exception_chain_from_the_interrupted_frame() {
    let start = BOOT.high - 0x400;
    let mut m = Memory::chain(BOOT, start, 3);
    // The vector's frame and the handler's records lie below the
    // interrupted code's frame; the walk never visits them.
    m.record(start - 0x200, start, 0xdead);
    let f = walk(start, &STACKS, m.read(), no_skip);
    assert_eq!(f.as_slice(), [0, 1, 2].map(ret));
}

/// The panic handler's and `core::panicking`'s frames are skipped, and
/// don't count towards the bound.
#[test]
fn the_panic_machinery_is_skipped() {
    let n = MAX_FRAMES as u64 + 3;
    let m = Memory::chain(EMERGENCY, EMERGENCY.low, n);
    let machinery = [ret(0), ret(1), ret(2)];
    let f = walk(EMERGENCY.low, &STACKS, m.read(), |r| machinery.contains(&r));
    assert_eq!(f.as_slice().len(), MAX_FRAMES);
    assert_eq!(f.as_slice()[0], ret(3));
    assert!(f.as_slice().iter().all(|r| !machinery.contains(r)));
}

#[test]
fn a_loop_ends_the_walk() {
    let fp = ENTRY.low + 0x800;
    let mut m = Memory::default();
    // A record that points at itself, and a pair that point at each
    // other.
    m.record(fp, fp, ret(0));
    assert_eq!(walk(fp, &STACKS, m.read(), no_skip).as_slice(), [ret(0)]);
    let mut m = Memory::default();
    m.record(fp, fp + 0x20, ret(0))
        .record(fp + 0x20, fp, ret(1));
    assert_eq!(
        walk(fp, &STACKS, m.read(), no_skip).as_slice(),
        [ret(0), ret(1)]
    );
}

#[test]
fn a_falling_frame_pointer_ends_the_walk() {
    let fp = ENTRY.low + 0x800;
    let mut m = Memory::default();
    m.record(fp, fp + 0x40, ret(0))
        .record(fp + 0x40, fp - 0x40, ret(1))
        .record(fp - 0x40, 0, ret(2));
    assert_eq!(
        walk(fp, &STACKS, m.read(), no_skip).as_slice(),
        [ret(0), ret(1)]
    );
}

#[test]
fn a_misaligned_frame_pointer_ends_the_walk() {
    let fp = ENTRY.low + 0x800;
    let mut m = Memory::default();
    m.record(fp, fp + 0x48, ret(0)).record(fp + 0x48, 0, ret(1));
    assert_eq!(walk(fp, &STACKS, m.read(), no_skip).as_slice(), [ret(0)]);
    // A misaligned start gives nothing.
    let mut m = Memory::default();
    m.record(fp + 8, 0, ret(0));
    assert!(walk(fp + 8, &STACKS, m.read(), no_skip).is_empty());
}

/// The record must lie in the stack that holds the first frame pointer:
/// a chain that leaves it, for another of the core's stacks or anywhere
/// else, ends there.
#[test]
fn a_frame_pointer_out_of_bounds_ends_the_walk() {
    let fp = EMERGENCY.low + 0x100;
    let mut m = Memory::default();
    // Into the entry stack, which is mapped but isn't this walk's.
    let other = ENTRY.low + 0x100;
    m.record(fp, other, ret(0)).record(other, 0, ret(1));
    assert_eq!(walk(fp, &STACKS, m.read(), no_skip).as_slice(), [ret(0)]);

    // The last record that fits under the stack's top is read; one at the
    // top, whose words lie above the stack, isn't.
    let last = EMERGENCY.high - 0x10;
    let mut m = Memory::default();
    m.record(fp, last, ret(0))
        .record(last, EMERGENCY.high, ret(1));
    m.record(EMERGENCY.high, 0, ret(2));
    let f = walk(fp, &STACKS, m.read(), no_skip);
    assert_eq!(f.as_slice(), [ret(0), ret(1)]);
}

#[test]
fn a_first_frame_pointer_in_no_stack_gives_no_frames() {
    let mut m = Memory::default();
    m.record(0x4000_0000, 0, ret(0));
    assert!(walk(0x4000_0000, &STACKS, m.read(), no_skip).is_empty());
    assert!(walk(0, &STACKS, m.read(), no_skip).is_empty());
    // A stack that doesn't exist holds nothing.
    assert!(walk(0, &[Stack::NONE], m.read(), no_skip).is_empty());
    // Nor does a stack at the top of the address space overflow.
    let top = Stack {
        low: u64::MAX - 0xf,
        high: u64::MAX,
    };
    assert!(!top.holds(u64::MAX - 0xf, 16));
}

#[test]
fn the_walk_stops_at_the_frame_bound() {
    let m = Memory::chain(ENTRY, ENTRY.low, MAX_FRAMES as u64 + 8);
    let f = walk(ENTRY.low, &STACKS, m.read(), no_skip);
    assert_eq!(f.as_slice().len(), MAX_FRAMES);
    assert_eq!(f.as_slice()[MAX_FRAMES - 1], ret(MAX_FRAMES as u64 - 1));
}

/// Records whose frames are all skipped: the walk still ends, after
/// `MAX_STEPS` records.
#[test]
fn the_walk_stops_at_the_step_bound() {
    let n = MAX_STEPS as u64 + 50;
    let start = ENTRY.low;
    let mut m = Memory::default();
    let mut visited = 0;
    for i in 0..n {
        let fp = start + 0x10 * i;
        m.record(fp, fp + 0x10, ret(i));
    }
    let f = walk(start, &STACKS, m.read(), |_| {
        visited += 1;
        true
    });
    assert!(f.is_empty());
    assert_eq!(visited, MAX_STEPS);
}

#[test]
fn a_zero_return_address_or_an_unreadable_word_ends_the_walk() {
    let fp = BOOT.low + 0x100;
    let mut m = Memory::default();
    m.record(fp, fp + 0x40, ret(0))
        .record(fp + 0x40, fp + 0x80, 0);
    m.record(fp + 0x80, 0, ret(2));
    assert_eq!(walk(fp, &STACKS, m.read(), no_skip).as_slice(), [ret(0)]);
    // The next record isn't there to read.
    let mut m = Memory::default();
    m.record(fp, fp + 0x40, ret(0));
    assert_eq!(walk(fp, &STACKS, m.read(), no_skip).as_slice(), [ret(0)]);
}

#[test]
fn the_stack_of_a_frame_pointer() {
    assert_eq!(stack_of(BOOT.low, &STACKS), Some(BOOT));
    assert_eq!(stack_of(ENTRY.high - 16, &STACKS), Some(ENTRY));
    assert_eq!(stack_of(ENTRY.high - 8, &STACKS), None);
    assert_eq!(stack_of(EMERGENCY.low + 0x10, &STACKS), Some(EMERGENCY));
    assert_eq!(stack_of(EMERGENCY.low - 0x10, &STACKS), None);
}

#[test]
fn a_call_site_is_the_instruction_before_the_return_address() {
    assert_eq!(call_site(0xffff_8000_0004_0104), 0xffff_8000_0004_0100);
    assert_eq!(call_site(0), u64::MAX - 3);
}
