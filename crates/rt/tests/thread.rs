// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread builder: its calls in order, the thread control block's
//! word 8 written before the registers, `tpidr` the thread-pointer area's
//! base (ADR 0060, rule 7), the TLS template's copy, and the undo after a
//! failure.

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use aspis_kil_format::word::Error;
use aspis_rt::abi::{address_space_v1, cnode_v1, memory_v1, thread_v1, untyped_v1};
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::kernel::AddressSpace;
use aspis_rt::slots::Slots;
use aspis_rt::thread::{BuildError, Builder, Tls};
use aspis_rt::untyped::Pool;
use aspis_rt::window::Area;
use aspis_startup_block::SelfRecord;
use common::{Answer, Seen, TestPage, recorder};
use idl_rt::kernel::Slot;
use idl_rt::kernel::buffer::{BUFFER_WORDS, ROOM};

fn child() -> SelfRecord {
    SelfRecord {
        root_cnode: 1,
        radix: 8,
        guard_size: 56,
        address_space: 2,
        main_thread: 3,
        main_sc: 4,
        fault_endpoint: 5,
        first_free: 128,
        ..SelfRecord::default()
    }
}

/// Page-aligned memory of the test's own, as the builder's window.
#[repr(C, align(4096))]
struct Window([u8; 16 * 4096]);

/// What the backend saw at `write_registers`: the registers, and the
/// thread control block's word 8 at that moment.
type AtWrite = Rc<RefCell<Option<(thread::plain::Registers, u64)>>>;

/// What the backend saw at `set_ipc_buffer`: the IPC buffer's first word
/// at that moment, which the builder writes first, since the kernel
/// registers only a resident page.
type AtIpc = Rc<RefCell<Option<u64>>>;

/// A backend that answers every call with success, except the method
/// `fail` of `fail_iface`, and records the registers at their write and
/// the word at `ipc_word` at the IPC buffer's registration.
fn backend(
    tcb_word: usize,
    ipc_word: usize,
    fail: Option<(u16, u16)>,
) -> (Rc<RefCell<Vec<Seen>>>, AtWrite, AtIpc) {
    let at: AtWrite = Rc::new(RefCell::new(None));
    let a = at.clone();
    let at_ipc: AtIpc = Rc::new(RefCell::new(None));
    let i = at_ipc.clone();
    let seen = recorder(move |c| {
        if Some((c.interface, c.method)) == fail {
            return Answer {
                word: Error::own(7).word(),
                output: vec![],
            };
        }
        if (c.interface, c.method) == (thread_v1::INTERFACE, thread_v1::set_ipc_buffer::INDEX) {
            // SAFETY: the word lies in the test's window, host memory the
            // test owns for the whole call.
            *i.borrow_mut() = Some(unsafe { (ipc_word as *const u64).read_volatile() });
        }
        if (c.interface, c.method) == (thread_v1::INTERFACE, thread_v1::write_registers::INDEX) {
            let page = aspis_rt::buffer::Page::current().unwrap();
            let mut area = [0u8; ROOM];
            page.read(BUFFER_WORDS, &mut area);
            let r = thread::buffer::decode_read_registers(&area).unwrap();
            // SAFETY: the word lies in the test's window, which the
            // builder wrote before this call.
            let w = unsafe { (tcb_word as *const u64).read_volatile() };
            *a.borrow_mut() = Some((r, w));
        }
        Answer::default()
    });
    (seen, at, at_ipc)
}

fn pool() -> Pool<4> {
    let mut p = Pool::new();
    p.add(0x40, 20, false);
    p
}

#[test]
fn makes_a_thread() {
    let _page = TestPage::install();
    let mut win = Box::new(Window([0xee; 16 * 4096]));
    let base = win.0.as_mut_ptr() as u64;
    let b = Builder::new(child(), base).stack(8192).priority(9, 4);
    assert_eq!(b.span().unwrap(), 8192 + 4096 + 5 * 4096);
    let stack_top = base + 4096 + 8192;
    let ipc = stack_top + 4096;
    let tp = ipc + 2 * 4096;
    let (seen, at, at_ipc) = backend((tp + 8) as usize, ipc as usize, None);
    let mut slots = Slots::from_self(&child()).unwrap();
    let mut pool = pool();
    // SAFETY: the window is the test's own memory, written only by the
    // builder; the backend maps nothing.
    let made = unsafe { b.make(&mut pool, &mut slots, 0x40_1000, &[7, 8]) }.unwrap();
    assert_eq!(made.thread.address(), 128);
    assert_eq!(made.sc.address(), 129);
    assert_eq!(
        (made.stack_top, made.ipc_buffer, made.thread_pointer),
        (stack_top, ipc, tp)
    );

    // The thread control block: word 0 is 0, word 8 the IPC buffer.
    let off = (tp - base) as usize;
    assert_eq!(&win.0[off..off + 8], &[0; 8]);
    assert_eq!(&win.0[off + 8..off + 16], &ipc.to_le_bytes());

    // The IPC buffer's first word, 0 in a window that read 0xee, already
    // written when the buffer was registered (map is lazy; the kernel
    // registers only a resident page).
    let ipc_off = (ipc - base) as usize;
    assert_eq!(&win.0[ipc_off..ipc_off + 8], &[0; 8]);
    assert_eq!(*at_ipc.borrow(), Some(0), "touched before set_ipc_buffer");

    // The registers, with word 8 already written when they were.
    let (r, word8) = (*at.borrow()).unwrap();
    assert_eq!(word8, ipc);
    assert_eq!(r.tpidr, tp, "tpidr is the thread-pointer area's base");
    assert_eq!((r.pc, r.sp, r.spsr), (0x40_1000, stack_top, 0));
    assert_eq!(&r.x[..3], &[7, 8, 0]);

    // The calls, in order.
    let calls: Vec<(u16, u16, u64, Vec<u64>)> = seen
        .borrow()
        .iter()
        .map(|c| (c.interface, c.method, c.target, c.input.clone()))
        .collect();
    let t = aspis_object_id::well_known::KERNEL_THREAD as u64;
    let sc = aspis_object_id::well_known::KERNEL_SCHED_CONTEXT as u64;
    let rw = 3;
    let expect: Vec<(u16, u16, u64, Vec<u64>)> = vec![
        (
            untyped_v1::INTERFACE,
            untyped_v1::retype::INDEX,
            0x40,
            vec![t, 0, 1, 0, 0, 128, 1],
        ),
        (
            untyped_v1::INTERFACE,
            untyped_v1::retype::INDEX,
            0x40,
            vec![sc, 8, 1, 0, 0, 129, 1],
        ),
        (
            untyped_v1::INTERFACE,
            untyped_v1::make_memory::INDEX,
            0x40,
            vec![2, 130],
        ),
        (
            untyped_v1::INTERFACE,
            untyped_v1::make_memory::INDEX,
            0x40,
            vec![1, 131],
        ),
        (
            untyped_v1::INTERFACE,
            untyped_v1::make_memory::INDEX,
            0x40,
            vec![1, 132],
        ),
        (
            memory_v1::INTERFACE,
            memory_v1::map::INDEX,
            130,
            vec![2, base + 4096, 0, 2, rw, 1 << 62],
        ),
        (
            memory_v1::INTERFACE,
            memory_v1::map::INDEX,
            131,
            vec![2, ipc, 0, 1, rw, 1 << 62],
        ),
        (
            memory_v1::INTERFACE,
            memory_v1::map::INDEX,
            132,
            vec![2, tp, 0, 1, rw, 1 << 62],
        ),
        (
            thread_v1::INTERFACE,
            thread_v1::configure_space::INDEX,
            128,
            vec![1, 2],
        ),
        (
            thread_v1::INTERFACE,
            thread_v1::set_ipc_buffer::INDEX,
            128,
            vec![131, ipc],
        ),
        (
            thread_v1::INTERFACE,
            thread_v1::set_endpoint::INDEX,
            128,
            vec![0, 5],
        ),
        (
            thread_v1::INTERFACE,
            thread_v1::set_mcp::INDEX,
            128,
            vec![3, 4],
        ),
        (
            thread_v1::INTERFACE,
            thread_v1::set_priority::INDEX,
            128,
            vec![3, 9],
        ),
        (
            thread_v1::INTERFACE,
            thread_v1::write_registers::INDEX,
            128,
            vec![],
        ),
    ];
    assert_eq!(calls, expect);

    // Bind and resume.
    seen.borrow_mut().clear();
    made.bind_and_resume().unwrap();
    let calls: Vec<(u16, u64, Vec<u64>)> = seen
        .borrow()
        .iter()
        .map(|c| (c.method, c.target, c.input.clone()))
        .collect();
    assert_eq!(
        calls,
        [
            (thread_v1::bind_context::INDEX, 128, vec![129]),
            (thread_v1::resume::INDEX, 128, vec![]),
        ]
    );
}

#[test]
fn copies_the_tls_template() {
    let _page = TestPage::install();
    // A template of 5 octets in 20, aligned to 16, at an address 8 past a
    // multiple of 16: its offset is 16 + ((addr - 16) mod 16) = 24.
    #[repr(C, align(16))]
    struct Template([u8; 32]);
    let template = Box::new(Template(*b"--------HELLO-------------------"));
    let addr = template.0.as_ptr() as u64 + 8;
    let tls = Tls {
        template: addr,
        filesz: 5,
        memsz: 20,
        align: 16,
    };
    assert_eq!(tls.offset(), 24);
    let mut win = Box::new(Window([0xee; 16 * 4096]));
    let base = win.0.as_mut_ptr() as u64;
    let b = Builder::new(child(), base).stack(4096).tls(Some(tls));
    let tp = base + 4096 + 4096 + 4096 + 2 * 4096;
    let _ = backend((tp + 8) as usize, (tp - 2 * 4096) as usize, None);
    let mut slots = Slots::from_self(&child()).unwrap();
    let mut pool = pool();
    // SAFETY: as in `makes_a_thread`.
    unsafe { b.make(&mut pool, &mut slots, 1, &[]) }.unwrap();
    let off = (tp - base) as usize + 24;
    assert_eq!(&win.0[off..off + 5], b"HELLO");
    assert!(win.0[off + 5..off + 20].iter().all(|&b| b == 0));
    assert_eq!(win.0[off + 20], 0xee, "nothing past the memory size");

    // A template the builder can't take.
    for bad in [
        Tls { align: 3, ..tls },
        Tls { align: 8192, ..tls },
        Tls { filesz: 21, ..tls },
        Tls {
            memsz: u64::MAX,
            filesz: 0,
            ..tls
        },
    ] {
        let b = Builder::new(child(), base).tls(Some(bad));
        assert_eq!(b.span().unwrap_err(), BuildError::BadTls);
    }
    assert_eq!(
        Builder::new(child(), base).stack(100).span().unwrap_err(),
        BuildError::BadStack
    );
}

#[test]
fn a_failure_undoes_what_was_made() {
    let _page = TestPage::install();
    let mut win = Box::new(Window([0; 16 * 4096]));
    let base = win.0.as_mut_ptr() as u64;
    let b = Builder::new(child(), base).stack(4096);
    let tp = base + 5 * 4096;
    let (seen, _, _) = backend(
        (tp + 8) as usize,
        (tp - 2 * 4096) as usize,
        Some((thread_v1::INTERFACE, thread_v1::set_priority::INDEX)),
    );
    let mut slots = Slots::from_self(&child()).unwrap();
    let mut pool = pool();
    // SAFETY: as in `makes_a_thread`.
    let r = unsafe { b.make(&mut pool, &mut slots, 1, &[]) };
    assert!(matches!(r, Err(BuildError::Thread(_))));
    let calls: Vec<(u16, u16, Vec<u64>)> = seen
        .borrow()
        .iter()
        .skip_while(|c| {
            c.method != thread_v1::set_priority::INDEX || c.interface != thread_v1::INTERFACE
        })
        .skip(1)
        .map(|c| (c.interface, c.method, c.input.clone()))
        .collect();
    let space = address_space_v1::INTERFACE;
    let unmap = address_space_v1::unmap::INDEX;
    let cn = cnode_v1::INTERFACE;
    let del = cnode_v1::delete::INDEX;
    assert_eq!(
        calls,
        [
            (space, unmap, vec![base + 4096, 1]),
            (space, unmap, vec![base + 3 * 4096, 1]),
            (space, unmap, vec![tp, 1]),
            (cn, del, vec![132, 64]),
            (cn, del, vec![131, 64]),
            (cn, del, vec![130, 64]),
            (cn, del, vec![129, 64]),
            (cn, del, vec![128, 64]),
        ]
    );
    // The slots came back.
    let again: Vec<u64> = (0..5).map(|_| slots.alloc().unwrap().address).collect();
    assert_eq!(again, [128, 129, 130, 131, 132]);

    // Out of memory: nothing to undo but the slots.
    let mut empty: Pool<1> = Pool::new();
    let mut slots = Slots::from_self(&child()).unwrap();
    // SAFETY: as above.
    let r = unsafe { b.make(&mut empty, &mut slots, 1, &[]) };
    assert!(matches!(r, Err(BuildError::Alloc(_))));
    assert_eq!(slots.alloc().unwrap().address, 128, "given back");
    assert_eq!(slots.remaining(), 128 - 1, "all five, stepped back");
    drop(win);
}

/// The root server's SELF ("What the root server receives"): its slots
/// are root slots through the bridge, `(34 << 7) | r`.
fn root_server() -> SelfRecord {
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

/// Over the root server's `Slots::from_self`, each call names a slot the
/// way the kernel's lookup reaches it: retype into SELF's root at node
/// 0/0 and the root slot's offset; make_memory and invocations through
/// the bridge, at 64 bits; the undo's deletes by root slot at 57 bits.
/// aspis-spawn's `root_server_shape` test runs the same against a model
/// of the lookups.
#[test]
fn names_the_root_servers_slots() {
    let _page = TestPage::install();
    let mut win = Box::new(Window([0; 16 * 4096]));
    let base = win.0.as_mut_ptr() as u64;
    let b = Builder::new(root_server(), base).stack(4096);
    let tp = base + 5 * 4096;
    let (seen, _, _) = backend(
        (tp + 8) as usize,
        (tp - 2 * 4096) as usize,
        Some((thread_v1::INTERFACE, thread_v1::set_priority::INDEX)),
    );
    let mut slots = Slots::from_self(&root_server()).unwrap();
    let mut pool = pool();
    // SAFETY: as in `makes_a_thread`.
    let r = unsafe { b.make(&mut pool, &mut slots, 1, &[]) };
    assert!(matches!(r, Err(BuildError::Thread(_))));
    let bridged = |r: u64| (34 << 7) | r;
    let calls: Vec<(u16, u16, u64, Vec<u64>)> = seen
        .borrow()
        .iter()
        .filter(|c| {
            c.interface != memory_v1::INTERFACE && c.interface != address_space_v1::INTERFACE
        })
        .map(|c| (c.interface, c.method, c.target, c.input.clone()))
        .collect();
    let t = aspis_object_id::well_known::KERNEL_THREAD as u64;
    let sc = aspis_object_id::well_known::KERNEL_SCHED_CONTEXT as u64;
    let ut = untyped_v1::INTERFACE;
    let (th, cn) = (thread_v1::INTERFACE, cnode_v1::INTERFACE);
    let del = cnode_v1::delete::INDEX;
    assert_eq!(
        calls,
        [
            (
                ut,
                untyped_v1::retype::INDEX,
                0x40,
                vec![t, 0, bridged(1), 0, 0, 35, 1]
            ),
            (
                ut,
                untyped_v1::retype::INDEX,
                0x40,
                vec![sc, 8, bridged(1), 0, 0, 36, 1]
            ),
            (
                ut,
                untyped_v1::make_memory::INDEX,
                0x40,
                vec![1, bridged(37)]
            ),
            (
                ut,
                untyped_v1::make_memory::INDEX,
                0x40,
                vec![1, bridged(38)]
            ),
            (
                ut,
                untyped_v1::make_memory::INDEX,
                0x40,
                vec![1, bridged(39)]
            ),
            (
                th,
                thread_v1::configure_space::INDEX,
                bridged(35),
                vec![bridged(1), 3 << 7]
            ),
            (
                th,
                thread_v1::set_ipc_buffer::INDEX,
                bridged(35),
                vec![bridged(38), base + 3 * 4096]
            ),
            (th, thread_v1::set_mcp::INDEX, bridged(35), vec![2 << 7, 0]),
            (
                th,
                thread_v1::set_priority::INDEX,
                bridged(35),
                vec![2 << 7, 0]
            ),
            (cn, del, bridged(1), vec![39, 57]),
            (cn, del, bridged(1), vec![38, 57]),
            (cn, del, bridged(1), vec![37, 57]),
            (cn, del, bridged(1), vec![36, 57]),
            (cn, del, bridged(1), vec![35, 57]),
        ]
    );
    assert_eq!(slots.alloc().unwrap().address, bridged(35), "given back");
    drop(win);
}

extern "C" fn never(_: u64) -> ! {
    unreachable!("the backend runs no thread")
}

/// A thread in an area: at its start, with its entry and its argument. Its
/// stack is touched, every page of it, before its registers are written.
#[test]
fn makes_a_resident_thread_in_an_area() {
    let _page = TestPage::install();
    let mut win = Box::new(Window([0xee; 16 * 4096]));
    let base = win.0.as_mut_ptr() as u64;
    let own = AddressSpace::from(Slot(child().address_space));
    // A guard, 3 pages of stack, a guard, the buffer, a guard, the
    // thread-pointer page and a guard: 9.
    let b = Builder::new(child(), 0).stack(3 * 4096).resident();
    let tp = base + 7 * 4096;
    let (seen, at, _) = backend((tp + 8) as usize, (tp - 2 * 4096) as usize, None);
    let mut slots = Slots::from_self(&child()).unwrap();
    let mut pool = pool();
    for (space, pages) in [(own, 8), (AddressSpace::from(Slot(77)), 16)] {
        // SAFETY: the area is the test's own memory, which nothing else
        // uses while it lives.
        let area = unsafe { Area::new(space, base, pages) }.unwrap();
        let r = b.make_in(area, &mut pool, &mut slots, never, 5);
        assert_eq!(r.unwrap_err(), BuildError::BadStack, "{pages} pages");
    }
    assert!(seen.borrow().is_empty(), "a refusal makes no call");
    // SAFETY: as above.
    let area = unsafe { Area::new(own, base, 9) }.unwrap();
    let made = b.make_in(area, &mut pool, &mut slots, never, 5).unwrap();
    assert_eq!(made.stack_top, base + 4 * 4096);
    let (r, _) = (*at.borrow()).unwrap();
    let entry = never as extern "C" fn(u64) -> ! as *const () as usize as u64;
    assert_eq!((r.pc, r.x[0], r.x[1]), (entry, 5, 0));
    let page = |n: usize| &win.0[n * 4096..n * 4096 + 9];
    for n in 1..4 {
        assert_eq!(page(n), [0, 0, 0, 0, 0, 0, 0, 0, 0xee], "stack page {n}");
    }
    for guard in [0, 4] {
        assert_eq!(page(guard), [0xee; 9], "the guard at {guard}");
    }
}
