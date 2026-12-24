// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis-ceremony` allocates (C35): when it reads its disk, which
//! anybody can have written, and in whole runs, for its program's heap. It is
//! here for the counting allocator. It is one test in a program of its own,
//! since the count is the whole program's.
//!
//! What the models of a node allocate isn't a run's. Nor is the message of a
//! call, which the program writes: the one of `found` has the genesis once
//! more, and its length is printed.

use std::{cell::Cell, convert::Infallible, rc::Rc};

use aspis_ceremony::{
    disk::{Area, Disk, DiskError, HEADER, SECTOR, read},
    run::End,
    world::SECOND,
};
use aspis_crypto::hash::sha3_256;

#[allow(clippy::duplicate_mod)]
#[path = "../../../crates/ceremony/tests/common/mod.rs"]
mod common;
#[allow(clippy::duplicate_mod)]
#[path = "../../../crates/ceremony/tests/node/mod.rs"]
mod node;

use node::{Bound, Meter, Node, person::Person};

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::unlimited();

/// The ceremony's disk, which allocates nothing.
struct Fixed(Vec<u8>);

impl Disk for Fixed {
    type Error = Infallible;

    fn read(&mut self, first: u32, to: &mut [u8]) -> Result<(), Infallible> {
        let at = first as usize * SECTOR;
        to.copy_from_slice(&self.0[at..at + to.len()]);
        Ok(())
    }

    fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Infallible> {
        panic!("nothing is written")
    }
}

/// Reads `area` when it holds `body` under a header that says `length`, and
/// gives what came of it and the most octets that were live meanwhile.
fn reading(area: Area, length: u32, body: &[u8]) -> (Option<DiskError<Infallible>>, usize) {
    let mut disk = Fixed(vec![0; 768 * SECTOR]);
    let head = [
        &area.magic()[..],
        &1_u16.to_be_bytes(),
        &length.to_be_bytes(),
        &sha3_256(body),
    ];
    let octets = [&head.concat()[..], body].concat();
    let at = area.first() as usize * SECTOR;
    disk.0[at..at + octets.len()].copy_from_slice(&octets);
    fuzz_alloc::reset_peak();
    let base = fuzz_alloc::live();
    let found = read(&mut disk, area);
    let peak = fuzz_alloc::peak().saturating_sub(base);
    (found.err(), peak)
}

/// One after the other, since both count.
#[test]
fn what_is_allocated() {
    nothing_is_allocated_beyond_the_bodys_length();
    whole_runs_fit_in_the_heap();
}

fn nothing_is_allocated_beyond_the_bodys_length() {
    let garbage: Vec<_> = (0..65_536_u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    for area in [Area::Answers, Area::Results] {
        let body = &garbage[..area.capacity().min(garbage.len())];
        // No list of a type of the ceremony's is decoded into memory, so
        // the body is all there is, even when it is no record.
        let (error, peak) = reading(area, body.len() as u32, body);
        assert_eq!(error, Some(DiskError::Body));
        assert_eq!(peak, body.len(), "{area:?}");
    }
    for area in Area::ALL {
        let most = (area.sectors() as usize * SECTOR - HEADER) as u32;
        for length in [0, most + 1, u32::MAX] {
            let (error, peak) = reading(area, length, &[1; 64]);
            assert_eq!(error, Some(DiskError::Length));
            assert_eq!(peak, 0, "{area:?}: nothing is made for {length}");
        }
        // The hash is wrong for a longer body than the one that is there.
        let (error, peak) = reading(area, most, &[1; 64]);
        assert_eq!(error, Some(DiskError::Hash));
        assert_eq!(peak, most as usize);
    }
}

// ---- Whole runs ----------------------------------------------------------

/// The heap that its program is to have (C35's plan), and the most that a run
/// may have of it at once: a quarter is for messages, and for the holes
/// between blocks.
const HEAP: usize = 1024 * 1024;
const MOST: usize = HEAP / 4 * 3;
/// The most of its stack that a run may have used when it calls out, of the
/// program's 256 KiB. What a check of a signature takes isn't in it.
const STACK: usize = 64 * 1024;

/// What a run allocates, without what the node does meanwhile.
#[derive(Default)]
struct Counts {
    /// The octets that aren't the run's.
    others: Cell<usize>,
    /// What was live when the node was called.
    before: Cell<usize>,
    /// The most that were the run's.
    most: Cell<usize>,
    /// Where the run's stack begins, and how deep a call was.
    stack: Cell<usize>,
    depth: Cell<usize>,
}

/// About where the stack ends now.
#[inline(never)]
fn stack_now() -> usize {
    let here = 0u8;
    std::ptr::from_ref(std::hint::black_box(&here)).addr()
}

impl Meter for Counts {
    fn begins(&self) {
        self.others.set(fuzz_alloc::live());
        self.stack.set(stack_now());
        fuzz_alloc::reset_peak();
    }

    fn leaves(&self) {
        let own = fuzz_alloc::peak().saturating_sub(self.others.get());
        self.most.set(self.most.get().max(own));
        let depth = self.stack.get().saturating_sub(stack_now());
        self.depth.set(self.depth.get().max(depth));
        self.before.set(fuzz_alloc::live());
    }

    fn is_back(&self, given: usize) {
        let others = self.others.get() + fuzz_alloc::live() - self.before.get() - given;
        self.others.set(others);
        fuzz_alloc::reset_peak();
    }
}

/// Runs of `person`'s until all is answered, with the last one's end and the
/// most that one of them had on the heap.
fn measured(what: &str, node: &mut Node, person: &mut Person) -> (End, usize) {
    let counts = Rc::new(Counts::default());
    node.meter = Some(counts.clone());
    let mut bound = Bound::new(20, 60);
    let end = loop {
        bound.step();
        match node.run().end() {
            End::Open(_) => person.answer(node),
            End::Stands { questions, .. } if !questions.is_empty() => person.answer(node),
            end => break end,
        }
    };
    node.meter = None;
    let (most, depth) = (counts.most.get(), counts.depth.get());
    let kib = |octets: usize| octets.div_ceil(1024);
    println!(
        "{what}: {} KiB of the heap, {} KiB of the stack",
        kib(most),
        kib(depth)
    );
    assert!(most > 10_000 && most <= MOST, "{what} takes {most} octets");
    assert!(
        depth > 0 && depth <= STACK,
        "{what}: {depth} octets of the stack"
    );
    (end, most)
}

/// A founding with the longest name, and a session with a new revocation list
/// of its realm.
fn whole_runs_fit_in_the_heap() {
    let mut node = Node::new(1);
    node.search = 5 * SECOND;
    let mut person = Person::called(&common::longest_name());
    let (end, most) = measured("a founding", &mut node, &mut person);
    assert!(matches!(end, End::Founded { .. }), "{end}");
    let (tree, message) = (&node.watch.tree, node.watch.message);
    println!("its {} records and the files: {message} octets", tree.len());
    // They may be there twice more while the message is written. That isn't
    // when the run itself has the most.
    assert!(most + 2 * message <= HEAP / 8 * 7);

    for _ in 0..2 {
        node.boot();
    }
    let mut person = Person::called(&common::longest_name()).for_a_crl();
    let (end, _) = measured("a session for a list", &mut node, &mut person);
    // The minutes since 1970, two hours into 2027.
    let hours = 29_979_360 + 120..29_979_360 + 180;
    assert!(
        matches!(end, End::Renewed { number, .. } if hours.contains(&number)),
        "{end}"
    );
}
