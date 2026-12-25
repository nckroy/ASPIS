// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start's host-testable half: a block decoded from a copy, the root
//! CNode recorded, the slot and untyped allocators made from it, every
//! failure before `main` and its code (K65, K81).

mod common;

use aspis_rt::cspace;
use aspis_rt::library::InstallError;
use aspis_rt::slots::Slots;
use aspis_rt::start::{Effects, FREE, Failure, Start, prepare, startup};
use aspis_rt::untyped::{Pool, physical, placed};
use aspis_startup_block::{
    Block, Cap, Error, Id, Image, Library, MainThread, MemoryRange, PAGE, Piece, Prefix,
    SelfRecord, Systype, Writer, layout, root_server, spawn_prefix,
};
use common::{Answer, recorder};

/// A 1.0 block: none of 1.1's records.
fn block(s: &SelfRecord) -> Vec<u8> {
    let pieces = (0..300).map(|k| Piece {
        bits: 12 + (k % 3) as u8,
        device: false,
    });
    block_with(s, pieces, |_| {})
}

/// A block with UNTYPED's `pieces`, and the records `after` writes after
/// IMAGE.
fn block_with(
    s: &SelfRecord,
    pieces: impl ExactSizeIterator<Item = Piece>,
    after: impl FnOnce(&mut Writer<'_>),
) -> Vec<u8> {
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    w.library(Library {
        base: layout::LIBRARY_BASE,
        size: 0x4000,
    })
    .unwrap();
    w.caps([Cap {
        address: 6 << 7,
        name: b"log_ring",
    }])
    .unwrap();
    w.self_record(s).unwrap();
    w.untyped(16 << 7, pieces).unwrap();
    w.id(&Id::absent(0)).unwrap();
    let a = layout::StartArea::new(1, layout::DEFAULT_STACK).unwrap();
    w.main_thread(&MainThread {
        stack_base: a.stack_base,
        stack_size: a.stack_size,
        guard_size: a.guard_size,
        ipc_buffer: a.ipc_buffer,
        thread_pointer: a.tp_base,
        ..MainThread::default()
    })
    .unwrap();
    w.image(&Image {
        base: layout::PROGRAM_BASE,
        ..Image::default()
    })
    .unwrap();
    after(&mut w);
    let n = w.finish().unwrap().len;
    page[..n].to_vec()
}

#[test]
fn prepares_the_root_servers_start() {
    let s = root_self();
    let b = block(&s);
    // The runtime decodes a page-sized copy, zero past the block.
    let mut copy = [0u8; PAGE];
    copy[..b.len()].copy_from_slice(&b);
    let decoded = Block::decode(&copy).unwrap();
    let mut pool = Box::new(Pool::new());
    let mut start = prepare(decoded, &mut pool).unwrap();
    assert_eq!(start.cap("log_ring"), Some(6 << 7));
    assert_eq!(cspace::root().unwrap().0, (34 << 7) | 1);
    let l = cspace::layout();
    let root = l.as_slice()[0];
    assert_eq!((root.radix, root.guard_size), (7, 50));
    // Root slot 35, through the bridge in root slot 34 (K65).
    assert_eq!(start.slots.alloc().unwrap().address, (34 << 7) | 35);
    assert_eq!(start.untyped.len(), 300);
    let first: Vec<(u64, u8)> = start.untyped.pieces().take(3).map(|p| (p.0, p.1)).collect();
    assert_eq!(
        first,
        [(16 << 7, 12), ((16 << 7) + 1, 13), ((16 << 7) + 2, 14)]
    );
}

/// The manager session is SELF's, and none is None. The startup block's
/// addresses become slots, in either root's shape.
#[test]
fn an_address_of_the_block_names_its_slot() {
    let child = SelfRecord {
        root_cnode: 1,
        radix: 8,
        guard_size: 56,
        address_space: 2,
        main_thread: 3,
        main_sc: 4,
        fault_endpoint: 5,
        manager_session: 6,
        first_free: 128,
        ..SelfRecord::default()
    };
    // Not through `prepare`, which records a root for the whole process.
    let with = |s: SelfRecord, f: &dyn Fn(&Start<'_>)| {
        let copy = copy_of(&block(&s));
        let block = Block::decode(&copy).unwrap();
        let slots = Slots::from_self(&block.self_).unwrap();
        let untyped = &mut Box::new(Pool::new());
        f(&Start {
            block,
            slots,
            untyped,
        });
    };
    with(child, &|start| {
        let e = start.manager_session().expect("a session");
        let at = start.slot(e.address()).unwrap();
        assert_eq!((at.root, at.address, at.index, at.depth), (1, 6, 6, 64));
        // It is the slot whatever became of the free ones.
        assert_eq!(start.slots.slot(6), Some(at));
        // The log ring's address in the block is past this root.
        assert_eq!(start.slot(start.cap("log_ring").unwrap()), None);
        assert_eq!(start.slot(256), None);
    });
    with(root_self(), &|start| {
        assert!(start.manager_session().is_none());
        // Root slot 6's own address, and the bridge's.
        let own = start.slot(start.cap("log_ring").unwrap()).unwrap();
        assert_eq!((own.address, own.index, own.depth), ((34 << 7) | 6, 6, 57));
        assert_eq!(start.slot(own.address), Some(own));
        // A slot of a CNode in root slot 6 is none of the root's.
        assert_eq!(start.slot((6 << 7) | 1), None);
    });
}

/// A name says nothing of its slot. The root server asks whether the machine
/// has a framebuffer this way (C24): an empty slot is no object, though the
/// kernel's answer about it is no error.
#[test]
fn an_empty_slot_is_no_object() {
    const NONE: u64 = 0;
    const LOG_RING: u64 = 0x0110;
    let answers = [
        (0, LOG_RING, true),
        // It is there, whatever may be done with it.
        (0, 0x0111, true),
        (0, NONE, false),
        // No such slot.
        (aspis_kil_format::word::Error::own(4).word(), 0, false),
    ];
    for (word, kind, there) in answers {
        let seen = recorder(move |_| Answer {
            word,
            output: if word == 0 { vec![kind, 0] } else { vec![] },
        });
        let s = root_self();
        let copy = copy_of(&block(&s));
        let block = Block::decode(&copy).unwrap();
        let slots = Slots::from_self(&block.self_).unwrap();
        let untyped = &mut Box::new(Pool::new());
        let start = Start {
            block,
            slots,
            untyped,
        };
        let slot = start.slot(6 << 7);
        assert!(slot.is_some());
        let found = start.object("log_ring");
        assert_eq!(found, slot.filter(|_| there), "{word:#x} {kind:#x}");
        // It asked for the root's slot 6, at that slot's own depth.
        {
            let seen = seen.borrow();
            assert_eq!(seen.len(), 1);
            assert_eq!((seen[0].interface, seen[0].method), (0x0107, 7));
            assert_eq!(
                (seen[0].target, &seen[0].input[..]),
                (s.root_cnode, &[6, 57][..])
            );
        }
        // One that the block doesn't name needs no call.
        assert_eq!(start.object("framebuffer"), None);
        assert_eq!(seen.borrow().len(), 1);

        // The page with the slot's key has no name, and a slot that both sides
        // know. The question is the same.
        let at = root_server::SLOT_KEY;
        let address = root_server::bridged(at);
        assert!(
            start
                .block
                .caps
                .unwrap()
                .iter()
                .all(|c| c.address != address)
        );
        let found = start.object_at(address);
        assert_eq!(found, start.slot(address).filter(|_| there));
        assert!(found.is_none_or(|s| (s.address, s.index) == (address, at)));
        {
            let seen = seen.borrow();
            assert_eq!(seen.len(), 2);
            assert_eq!((seen[1].interface, seen[1].method), (0x0107, 7));
            assert_eq!(
                (seen[1].target, &seen[1].input[..]),
                (s.root_cnode, &[at, 57][..])
            );
        }
        // An address that is no root slot's needs no call either.
        assert_eq!(start.object_at((at << 7) | 1), None);
        assert_eq!(seen.borrow().len(), 2);
    }
}

#[test]
fn failure_codes() {
    assert_eq!(Failure::Block(Error::Truncated).code(), 0x100);
    assert_eq!(Failure::Block(Error::BadMagic).code(), 0x101);
    assert_eq!(Failure::Tcb.code(), 0x200);
    assert_eq!(Failure::Slots.code(), 0x500);
    assert_eq!(Failure::Twice.code(), 0x600);
    assert_eq!(aspis_rt::exit::PANIC, 101);
    // The exit brk's syndrome: EC 0x3c, the immediate in ISS.
    assert!(aspis_rt::exit::is_exit((0x3c << 26) | (1 << 25) | 0x0e00));
    assert!(!aspis_rt::exit::is_exit((0x3c << 26) | 1));
    assert!(!aspis_rt::exit::is_exit((0x15 << 26) | 0x0e00));
}

/// K81's status is the main thread's only when the main thread is
/// stopped at the exit `brk` the fault names.
#[test]
fn ending_reads_the_main_threads_status_only_at_its_brk() {
    use aspis_rt::exit::{Ending, ending};
    let exit = (0x3c << 26) | (1 << 25) | 0x0e00;
    let x = [7, 0x1000, 12];
    assert_eq!(
        ending(0x40_1234, exit, 0x40_1234, x),
        Ending::Exit {
            status: 7,
            x1: 0x1000,
            x2: 12
        }
    );
    // Another thread's exit or panic: the main thread is elsewhere, so its
    // x0 isn't the status.
    assert_eq!(ending(0x40_1234, exit, 0x40_2000, x), Ending::Elsewhere);
    assert_eq!(ending(0x40_1234, exit, 0, x), Ending::Elsewhere);
    // Not an exit: another brk, or another fault, at the same pc.
    assert_eq!(
        ending(0x40_1234, (0x3c << 26) | 1, 0x40_1234, x),
        Ending::Fault
    );
    assert_eq!(
        ending(0x40_1234, (0x24 << 26) | 0x0e00, 0x40_1234, x),
        Ending::Fault
    );
}

/// The root server's SELF, which every test that records a root uses, so
/// the tests agree on the recorded root whatever their order.
fn root_self() -> SelfRecord {
    SelfRecord {
        root_cnode: (34 << 7) | 1,
        radix: 7,
        guard_size: 50,
        address_space: 3 << 7,
        main_thread: 2 << 7,
        main_sc: 5 << 7,
        first_free: 35 << 7,
        ..SelfRecord::default()
    }
}

/// A page-sized copy of `b`, zero past it.
fn copy_of(b: &[u8]) -> [u8; PAGE] {
    let mut copy = [0u8; PAGE];
    copy[..b.len()].copy_from_slice(b);
    copy
}

/// Effects that record what the start did.
struct Fake {
    /// What word 8 of the thread control block reads.
    word: u64,
    library: Result<(), InstallError>,
    seen: Vec<(&'static str, u64)>,
}

impl Fake {
    fn new(word: u64) -> Fake {
        Fake {
            word,
            library: Ok(()),
            seen: Vec::new(),
        }
    }
}

impl Effects for Fake {
    fn tcb_word(&mut self, tp: u64) -> u64 {
        self.seen.push(("tcb", tp));
        self.word
    }
    fn set_thread_pointer(&mut self, tp: u64) {
        self.seen.push(("tp", tp));
    }
    fn install_library(&mut self, base: u64) -> Result<(), InstallError> {
        self.seen.push(("library", base));
        self.library
    }
    fn install_id(&mut self, at: usize, prefix: Option<usize>) {
        self.seen.push(("id", at as u64));
        if let Some(p) = prefix {
            self.seen.push(("prefix", p as u64));
        }
    }
}

/// Each way the start fails before `main`, the failure `run` exits with
/// (status 102, the code in x1; K81), and what ran before it. `Root` and
/// `Slots` can't follow a block that decodes, since the decoder checks
/// SELF's shape; they guard `prepare` alone.
#[test]
fn every_failure_before_main() {
    let b = block(&root_self());
    let copy = copy_of(&b);
    let m = Block::decode(&copy).unwrap().main_thread;
    let (tp, ipc) = (m.thread_pointer, m.ipc_buffer);
    let id_at = Block::decode(&copy).unwrap().id_offset() as u64;
    let mut pool = Box::new(Pool::new());

    // A block that doesn't decode: nothing runs.
    let mut bad = copy;
    bad[0] ^= 1;
    let mut e = Fake::new(ipc);
    let f = startup(&bad, &mut e, &mut pool).err().unwrap();
    assert_eq!(f, Failure::Block(Error::BadMagic));
    assert_eq!(f.code(), 0x101);
    assert!(e.seen.is_empty());
    let f = startup(&[0u8; PAGE], &mut Fake::new(ipc), &mut pool)
        .err()
        .unwrap();
    assert!(matches!(f, Failure::Block(_)));
    assert_eq!(f.code() >> 8, 1);

    // Word 8 isn't the IPC buffer: TPIDR_EL0 is never set.
    let mut e = Fake::new(ipc + 8);
    let f = startup(&copy, &mut e, &mut pool).err().unwrap();
    assert_eq!((f, f.code()), (Failure::Tcb, 0x200));
    assert_eq!(e.seen, [("tcb", tp)]);

    // The library refused.
    let mut e = Fake::new(ipc);
    e.library = Err(InstallError::Twice);
    let f = startup(&copy, &mut e, &mut pool).err().unwrap();
    assert_eq!(
        (f, f.code()),
        (Failure::Library(InstallError::Twice), 0x300)
    );
    assert_eq!(
        e.seen,
        [("tcb", tp), ("tp", tp), ("library", layout::LIBRARY_BASE)]
    );

    // A start that passes: every effect, in order, and the allocators.
    let mut e = Fake::new(ipc);
    let mut start = startup(&copy, &mut e, &mut pool).ok().unwrap();
    assert_eq!(
        e.seen,
        [
            ("tcb", tp),
            ("tp", tp),
            ("library", layout::LIBRARY_BASE),
            ("id", id_at)
        ]
    );
    // Root slot 35, through the bridge in root slot 34 (K65).
    assert_eq!(start.slots.alloc().unwrap().address, (34 << 7) | 35);
    assert_eq!(aspis_rt::exit::START_FAILED, 102);
    // A 1.0 block: no prefix's place above, and no features.
    assert_eq!(start.cpu_features(), 0);
    assert_eq!(physical(&start, 0), None, "no RANGES");
}

/// 1.1's records reach the runtime: the prefix's place in the mapped
/// block, the feature word, and each piece's physical address, where
/// RANGES and UNTYPED agree (K90, K91).
#[test]
fn the_records_of_1_1() {
    let range = |base, size, device| MemoryRange { base, size, device };
    // RAM of 192 MiB from 1 GiB, less the 8 MiB at 1 GiB + 64 MiB that the
    // store took, then device memory.
    let ranges = [
        range(0x4000_0000, 0x400_0000, false),
        range(0x4480_0000, 0x780_0000, false),
        range(0x0900_0000, 0x3000, true),
    ];
    let want: Vec<(u64, u8, bool)> = ranges
        .iter()
        .flat_map(|r| {
            kmem::untyped::split(r.base, r.end(), r.device).map(|(b, n)| (b, n, r.device))
        })
        .collect();
    // 64 MiB; 8, 16, 32 and 64 MiB; then 8 and 4 KiB of device memory.
    let sizes: Vec<u8> = want.iter().map(|p| p.1).collect();
    assert_eq!(sizes, [26, 23, 24, 25, 26, 13, 12]);
    let pieces = |n: usize| {
        want[..n]
            .iter()
            .map(|&(_, bits, device)| Piece { bits, device })
            .collect::<Vec<_>>()
    };
    let start_of = |pieces: Vec<Piece>, f: &dyn Fn(&Start<'_>)| {
        let b = block_with(&root_self(), pieces.into_iter(), |w| {
            w.request_prefix(spawn_prefix(0)).unwrap();
            w.ranges(ranges).unwrap();
            w.cpu_features(1 | 1 << 9).unwrap();
        });
        let copy = copy_of(&b);
        let decoded = Block::decode(&copy).unwrap();
        let ipc = decoded.main_thread.ipc_buffer;
        let mut e = Fake::new(ipc);
        let mut pool = Box::new(Pool::new());
        let start = startup(&copy, &mut e, &mut pool).ok().unwrap();
        // The prefix's place, not its value: it is read from the mapped
        // block (K67).
        assert_eq!(
            e.seen[3..],
            [
                ("id", decoded.id_offset() as u64),
                ("prefix", decoded.request_prefix_offset().unwrap() as u64)
            ]
        );
        f(&start);
    };
    start_of(pieces(7), &|start| {
        // Bits this version doesn't know are kept.
        assert_eq!(start.cpu_features(), 1 | 1 << 9);
        for (k, &(base, _, _)) in want.iter().enumerate() {
            assert_eq!(physical(start, k), Some(base), "piece {k}");
        }
        assert_eq!(physical(start, want.len()), None);
        assert_eq!(physical(start, usize::MAX), None);
    });
    // All of them in one walk say the same, whatever UNTYPED says.
    let walks = |start: &Start<'_>| {
        let one_by_one = start.block.untyped.unwrap();
        let one_by_one = one_by_one.iter().enumerate();
        let one_by_one = one_by_one.filter_map(|(k, (at, p))| Some((at, p, physical(start, k)?)));
        assert!(placed(start).eq(one_by_one));
    };
    start_of(pieces(7), &walks);
    start_of(pieces(4), &walks);
    // The boot capability space was full: UNTYPED stops first.
    start_of(pieces(4), &|start| {
        assert_eq!(physical(start, 3), Some(want[3].0));
        assert_eq!(physical(start, 4), None);
    });
    // UNTYPED says more than the ranges, another size, or device memory
    // for RAM: no address rather than a wrong one.
    let mut wrong = pieces(7);
    wrong.push(Piece {
        bits: 12,
        device: true,
    });
    wrong[1].bits = 22;
    wrong[2].device = true;
    start_of(wrong, &|start| {
        walks(start);
        assert_eq!(physical(start, 0), Some(want[0].0));
        assert_eq!(physical(start, 1), None);
        assert_eq!(physical(start, 2), None);
        assert_eq!(physical(start, 3), Some(want[3].0));
        assert_eq!(physical(start, 7), None);
    });
}

/// 1.2's record reaches the runtime: each prefix with its capability's
/// address, and SYSTYPE (ADR 0078, rule 10).
#[test]
fn the_namespace() {
    let prefix = |path, grant| Prefix {
        path,
        cap: 0,
        grant,
    };
    let two = [prefix(&b"/"[..], true), prefix(b"/tmp", false)];
    for systype in [None, Some(Systype::Posix)] {
        let b = block_with(&root_self(), [].into_iter(), |w| {
            w.namespace(systype, two).unwrap();
        });
        let copy = copy_of(&b);
        let ipc = Block::decode(&copy).unwrap().main_thread.ipc_buffer;
        let mut pool = Box::new(Pool::new());
        let start = startup(&copy, &mut Fake::new(ipc), &mut pool).ok().unwrap();
        assert_eq!(start.systype(), systype);
        let log = start.cap("log_ring").unwrap();
        assert!(start.prefixes().eq(two.map(|p| (p, log))));
    }
    // A block without one, as the root server's is.
    let copy = copy_of(&block(&root_self()));
    let ipc = Block::decode(&copy).unwrap().main_thread.ipc_buffer;
    let mut pool = Box::new(Pool::new());
    let start = startup(&copy, &mut Fake::new(ipc), &mut pool).ok().unwrap();
    assert_eq!(start.prefixes().count(), 0);
    assert_eq!(start.systype(), None);
}

/// The free range, once, and never with something of the block's in it.
#[test]
fn the_free_range_is_given_once() {
    let s = root_self();
    let copy = copy_of(&block(&s));
    let with = |base: u64| {
        let mut block = Block::decode(&copy).unwrap();
        block.library.base = base;
        let untyped = &mut Box::new(Pool::new());
        let slots = Slots::from_self(&s).unwrap();
        let start = Start {
            block,
            slots,
            untyped,
        };
        start.area()
    };
    assert_eq!(with(FREE.start), None, "the library lies in it");
    let a = with(layout::LIBRARY_BASE).unwrap();
    assert_eq!(a.space().address(), s.address_space);
    assert_eq!(
        (a.base(), a.base() + a.pages() * 4096),
        (FREE.start, FREE.end)
    );
    assert_eq!(with(layout::LIBRARY_BASE), None, "given already");
}

/// Nothing before the start recorded one, and then the octets where they
/// are.
#[test]
fn the_environment_is_lent_where_it_is() {
    use aspis_rt::start::{environment, install_environment};
    assert_eq!(environment(), b"");
    let octets: &'static [u8] = b"RUN=1\0";
    // SAFETY: a static, which never changes.
    unsafe { install_environment(octets.as_ptr() as usize, octets.len()) };
    assert_eq!(environment(), octets);
    assert_eq!(environment().as_ptr(), octets.as_ptr());
}
