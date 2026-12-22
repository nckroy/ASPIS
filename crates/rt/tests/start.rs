// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start's host-testable half: a block decoded from a copy, the root
//! CNode recorded, the slot and untyped allocators made from it, every
//! failure before `main` and its code (K65, K81).

use aspis_rt::cspace;
use aspis_rt::library::InstallError;
use aspis_rt::slots::Slots;
use aspis_rt::start::{Effects, Failure, Start, prepare, startup};
use aspis_rt::untyped::Pool;
use aspis_startup_block::{
    Block, Cap, Error, Id, Image, Library, MainThread, PAGE, Piece, SelfRecord, Writer, layout,
};

fn block(s: &SelfRecord) -> Vec<u8> {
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
    w.untyped(
        16 << 7,
        (0..300).map(|k| Piece {
            bits: 12 + (k % 3) as u8,
            device: false,
        }),
    )
    .unwrap();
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
    fn install_id(&mut self, at: usize) {
        self.seen.push(("id", at as u64));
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
}
