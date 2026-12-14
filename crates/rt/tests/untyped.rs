// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The untyped pool against the kernel's retype arithmetic
//! (`kmem::untyped`): its watermarks follow the kernel's piece by piece,
//! it takes the smallest piece that fits, and it skips a stale piece
//! after one refused call.

mod common;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use aspis_kil_format::word::Error;
use aspis_rt::abi::untyped_v1;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::{AllocError, Object, Pool};
use common::{Answer, Seen, recorder};
use kmem::untyped::{ObjectType, Untyped};

/// A destination slot; the backend ignores it.
fn dest(offset: u64) -> CSlot {
    CSlot {
        root: 1,
        address: offset,
        index: offset,
        depth: 64,
        node_index: 0,
        node_depth: 0,
        offset,
    }
}

/// The kernel's object for a retype's kind and size argument.
fn kernel_type(kind: u64, size: u8) -> ObjectType {
    use aspis_object_id::well_known as wk;
    match kind as u16 {
        wk::KERNEL_UNTYPED => ObjectType::Untyped(size),
        wk::KERNEL_CNODE => ObjectType::CNode(size),
        wk::KERNEL_ADDRESS_SPACE => ObjectType::AddressSpace,
        wk::KERNEL_ENDPOINT => ObjectType::Endpoint,
        wk::KERNEL_THREAD => ObjectType::Thread,
        wk::KERNEL_SCHED_CONTEXT => ObjectType::SchedContext(size),
        wk::KERNEL_REPLY => ObjectType::Reply,
        wk::KERNEL_EVENTCOUNT => ObjectType::Eventcount,
        wk::KERNEL_WAIT_SET => ObjectType::WaitSet(size),
        k => panic!("kind {k:#x}"),
    }
}

/// The kernel's model of each piece, by capability address.
type Model = Rc<RefCell<HashMap<u64, Untyped>>>;

/// A backend that models each piece with `kmem`'s retype, and refuses
/// calls on the addresses in `stale` with `invalid_capability`.
fn kernel(pieces: &[(u64, u8)], stale: &[u64]) -> (Model, Rc<RefCell<Vec<Seen>>>) {
    let model: Model = Rc::new(RefCell::new(
        pieces
            .iter()
            .map(|&(a, bits)| (a, Untyped::new(a << 20, bits, false).unwrap()))
            .collect(),
    ));
    let m = model.clone();
    let stale = stale.to_vec();
    let seen = recorder(move |c| {
        assert_eq!(c.interface, untyped_v1::INTERFACE);
        if stale.contains(&c.target) {
            return Answer {
                word: Error::own(4).word(),
                output: vec![],
            };
        }
        let mut m = m.borrow_mut();
        let u = m.get_mut(&c.target).expect("a piece the pool holds");
        let r = if c.method == untyped_v1::retype::INDEX {
            u.retype(kernel_type(c.input[0], c.input[1] as u8), c.input[6])
        } else {
            assert_eq!(c.method, untyped_v1::make_memory::INDEX);
            u.retype(ObjectType::MemoryObject, 1)
        };
        Answer {
            word: if r.is_ok() { 0 } else { Error::own(17).word() },
            output: vec![],
        }
    });
    (model, seen)
}

/// A small deterministic generator, so a failure replays.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn watermarks_follow_the_kernels() {
    let pieces = [(0x10, 12), (0x11, 14), (0x12, 16), (0x13, 13), (0x14, 20)];
    let (model, _) = kernel(&pieces, &[]);
    let mut pool: Pool<8> = Pool::new();
    for (a, b) in pieces {
        assert!(pool.add(a, b, false));
    }
    let mut rng = Rng(0x706f_6f6c);
    let mut made = 0;
    for _ in 0..3000 {
        let ty = match rng.below(10) {
            0 => Object::Thread,
            1 => Object::Endpoint,
            2 => Object::Eventcount,
            3 => Object::Reply,
            4 => Object::SchedContext(8 + rng.below(5) as u8),
            5 => Object::CNode(1 + rng.below(8) as u8),
            6 => Object::AddressSpace,
            7 => Object::WaitSet(7 + rng.below(6) as u8),
            8 => Object::Untyped(12 + rng.below(3) as u8),
            _ => Object::Endpoint,
        };
        let count = 1 + rng.below(3);
        let r = if rng.below(8) == 0 {
            pool.make_memory(1, &dest(1))
        } else {
            pool.retype(ty, count, &dest(1))
        };
        match r {
            Ok(_) => made += 1,
            Err(AllocError::NoMemory) => {}
            Err(e) => panic!("{e:?}"),
        }
        for (a, _, w, usable) in pool.pieces() {
            assert!(usable);
            assert_eq!(w, model.borrow()[&a].watermark(), "piece {a:#x}");
        }
    }
    assert!(made > 100, "only {made} made");
    assert!(pool.free() < 1 << 14, "the pool filled: {}", pool.free());
}

#[test]
fn the_smallest_piece_that_fits() {
    let (_, seen) = kernel(&[(1, 20), (2, 12), (3, 14)], &[]);
    let mut pool: Pool<4> = Pool::new();
    pool.add(1, 20, false);
    pool.add(2, 12, false);
    pool.add(3, 14, false);
    pool.add(4, 30, true);
    assert!(!pool.add(5, 12, false), "full");
    // A thread (2 KiB) fits the 4 KiB piece.
    assert_eq!(pool.retype(Object::Thread, 1, &dest(9)).unwrap(), 1);
    assert_eq!(seen.borrow().last().unwrap().target, 2);
    // An 8 KiB address space doesn't: the 16 KiB piece.
    assert_eq!(pool.retype(Object::AddressSpace, 1, &dest(9)).unwrap(), 2);
    // Two more threads: one fits the 4 KiB piece's rest, one not.
    pool.retype(Object::Thread, 1, &dest(9)).unwrap();
    assert_eq!(seen.borrow().last().unwrap().target, 2);
    pool.retype(Object::Thread, 1, &dest(9)).unwrap();
    assert_eq!(seen.borrow().last().unwrap().target, 3);
    // Device memory is never used: a 1 GiB object doesn't fit.
    assert_eq!(
        pool.retype(Object::Untyped(30), 1, &dest(9)).unwrap_err(),
        AllocError::NoMemory
    );
    // The retype's words: kind, size, root, node, depth, offset, count.
    let p = pool.carve(16, &dest(42)).unwrap();
    assert_eq!((p.slot, p.bits), (42, 16));
    let last = seen.borrow().last().unwrap().clone();
    assert_eq!(last.target, 1);
    assert_eq!(
        last.input,
        vec![
            aspis_object_id::well_known::KERNEL_UNTYPED as u64,
            16,
            1,
            0,
            0,
            42,
            1
        ]
    );
}

#[test]
fn a_stale_piece_costs_one_call() {
    let (_, seen) = kernel(&[(1, 12), (2, 12), (3, 13)], &[1, 2]);
    let mut pool: Pool<4> = Pool::new();
    pool.add(1, 12, false);
    pool.add(2, 12, false);
    pool.add(3, 13, false);
    assert_eq!(pool.retype(Object::Thread, 1, &dest(9)).unwrap(), 2);
    let targets: Vec<u64> = seen.borrow().iter().map(|c| c.target).collect();
    assert_eq!(targets, [1, 2, 3]);
    // The spent pieces aren't tried again.
    pool.retype(Object::Thread, 1, &dest(9)).unwrap();
    assert_eq!(seen.borrow().last().unwrap().target, 3);
    assert_eq!(seen.borrow().len(), 4);
    let usable: Vec<bool> = pool.pieces().map(|p| p.3).collect();
    assert_eq!(usable, [false, false, true]);

    // Another refusal is the caller's: the piece stays.
    recorder(|_| Answer {
        word: Error::own(7).word(),
        output: vec![],
    });
    assert!(matches!(
        pool.retype(Object::Thread, 1, &dest(9)),
        Err(AllocError::Retype(_))
    ));
    assert!(pool.pieces().nth(2).unwrap().3);
}

#[test]
fn from_the_startup_block() {
    use aspis_startup_block::{
        Id, Image, Library, MainThread, PAGE, Piece, SelfRecord, Writer, layout,
    };
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    w.library(Library {
        base: layout::LIBRARY_BASE,
        size: 4096,
    })
    .unwrap();
    let s = SelfRecord {
        root_cnode: 1,
        radix: 8,
        guard_size: 56,
        address_space: 2,
        main_thread: 3,
        main_sc: 4,
        first_free: 128,
        ..SelfRecord::default()
    };
    w.self_record(&s).unwrap();
    w.untyped(
        80,
        [
            Piece {
                bits: 12,
                device: false,
            },
            Piece {
                bits: 20,
                device: true,
            },
        ]
        .into_iter(),
    )
    .unwrap();
    w.id(&Id::absent(0)).unwrap();
    w.main_thread(&MainThread {
        stack_base: 0x10_0000,
        stack_size: 4096,
        ipc_buffer: 0x20_0000,
        thread_pointer: 0x30_0000,
        ..MainThread::default()
    })
    .unwrap();
    w.image(&Image {
        base: layout::PROGRAM_BASE,
        ..Image::default()
    })
    .unwrap();
    let n = w.finish().unwrap().len;
    let b = aspis_startup_block::Block::decode(&page[..n]).unwrap();
    let pool: Pool<4> = Pool::from_block(&b.untyped.unwrap());
    let p: Vec<(u64, u8, u64, bool)> = pool.pieces().collect();
    assert_eq!(p, [(80, 12, 0, true), (81, 20, 0, false)]);
}
