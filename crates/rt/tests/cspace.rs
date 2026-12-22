// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The record of the process's CNodes (kernel specification K09): the root, the
//! CNodes made inside recorded ones, parents first, at most 16, and a
//! made CNode's calls in kinterface's order (retype into the slot; for a
//! guard, mutate into scratch and move back).
//!
//! The record is process-wide, so the tests here take turns.

mod common;

use std::sync::Mutex;

use aspis_rt::cspace::{
    self, Layout, MAX, MakeError, RecordError, guard_data, install_root, layout, make_cnode, record,
};
use aspis_rt::interfaces::cnode::v1 as cnode;
use aspis_rt::kernel::Untyped;
use aspis_rt::time::Deadline;
use common::{Answer, recorder};
use idl_rt::kernel::Slot;

static TURN: Mutex<()> = Mutex::new(());

const ROOT: u64 = 0x77;

fn entry(address: u64, depth: u8, radix: u8, guard_size: u8, guard: u64) -> Layout {
    Layout {
        address,
        depth,
        radix,
        guard_size,
        guard,
    }
}

#[test]
fn the_root_and_its_children() {
    let _t = TURN.lock().unwrap_or_else(|e| e.into_inner());
    assert!(install_root(Slot(ROOT), 0, 0, 0).is_err(), "radix 0");
    assert!(
        install_root(Slot(ROOT), 8, 2, 4).is_err(),
        "guard past its size"
    );
    install_root(Slot(ROOT), 8, 4, 0xa).unwrap();
    assert_eq!(cspace::root(), Some(Slot(ROOT)));
    // Slot 5 of the root: guard 0xa, index 5, 12 bits.
    let a = entry(0xa05, 12, 10, 0, 0);
    record(&a).unwrap();
    assert_eq!(record(&a), Err(RecordError::Invalid), "twice");
    // Not a slot of a recorded CNode: the guard is wrong.
    assert_eq!(
        record(&entry(0xb05, 12, 10, 0, 0)),
        Err(RecordError::Invalid)
    );
    // Nor is a depth no CNode resolves to.
    assert_eq!(
        record(&entry(0xa05, 13, 10, 0, 0)),
        Err(RecordError::Invalid)
    );
    // Inside a: 22 bits.
    let b = entry(0xa05 << 10 | 3, 22, 6, 36, 0x1234);
    record(&b).unwrap();
    let l = layout();
    assert_eq!(l.as_slice(), [entry(0, 0, 8, 4, 0xa), a, b]);
    // Forgetting a forgets b, which is inside it.
    assert!(cspace::forget(0xa05, 12));
    assert_eq!(layout().as_slice(), [entry(0, 0, 8, 4, 0xa)]);
    assert!(!cspace::forget(0xa05, 12));
    // At most 16.
    for i in 0..(MAX as u64 - 1) {
        record(&entry(0xa00 | i, 12, 4, 0, 0)).unwrap();
    }
    assert_eq!(record(&entry(0xaff, 12, 4, 0, 0)), Err(RecordError::Full));
    assert_eq!(layout().len(), MAX);
    // Installing the root again forgets the rest.
    install_root(Slot(ROOT), 8, 4, 0xa).unwrap();
    assert_eq!(layout().len(), 1);
}

#[test]
fn guard_data_is_size_then_guard() {
    assert_eq!(guard_data(4, 0xa), 4 | 0xa << 6);
    assert_eq!(guard_data(0, 0), 0);
}

#[test]
fn making_a_cnode() {
    let _t = TURN.lock().unwrap_or_else(|e| e.into_inner());
    install_root(Slot(ROOT), 8, 0, 0).unwrap();
    let fail_move = std::rc::Rc::new(std::cell::Cell::new(false));
    let fm = fail_move.clone();
    let seen = recorder(move |s| {
        let word = if (s.interface, s.method) == (0x0107, 6) && fm.get() {
            aspis_kil_format::word::Error::own(9).word()
        } else {
            0
        };
        Answer {
            word,
            output: vec![],
        }
    });
    let scratch = cnode::plain::SlotName {
        cnode: ROOT,
        index: 0xff,
        depth: 8,
    };
    let u = Untyped::from(Slot(0x30));
    // No guard: one retype, into the root's slot 7.
    make_cnode(u, 7, 8, 6, 0, 0, scratch).unwrap();
    {
        let s = seen.borrow();
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].interface, s[0].method, s[0].target),
            (0x0108, 1, 0x30)
        );
        assert_eq!(s[0].input, [0x0107, 6, ROOT, 0, 0, 7, 1]);
    }
    // A guard: retype into slot 7 of that CNode, then mutate it into
    // scratch with the guard, and move it back.
    seen.borrow_mut().clear();
    make_cnode(u, 7 << 6 | 7, 14, 4, 46, 0x3, scratch).unwrap();
    {
        let s = seen.borrow();
        let calls: Vec<(u16, u16)> = s.iter().map(|c| (c.interface, c.method)).collect();
        assert_eq!(calls, [(0x0108, 1), (0x0107, 5), (0x0107, 6)]);
        assert_eq!(s[0].input, [0x0107, 4, ROOT, 7, 8, 7, 1]);
        assert_eq!(s[1].target, ROOT);
        assert_eq!(
            s[1].input,
            [0xff, 8, ROOT, 7 << 6 | 7, 14, guard_data(46, 3)]
        );
        assert_eq!(s[2].input, [7 << 6 | 7, 14, ROOT, 0xff, 8]);
    }
    assert_eq!(layout().len(), 3);
    // A failed move empties scratch and records nothing.
    fail_move.set(true);
    seen.borrow_mut().clear();
    let e = make_cnode(u, 7 << 6 | 8, 14, 4, 46, 0x3, scratch).unwrap_err();
    assert!(matches!(e, MakeError::Cnode(_)));
    let calls: Vec<(u16, u16)> = seen
        .borrow()
        .iter()
        .map(|c| (c.interface, c.method))
        .collect();
    assert_eq!(calls, [(0x0108, 1), (0x0107, 5), (0x0107, 6), (0x0107, 2)]);
    assert_eq!(layout().len(), 3);
    // Not in a recorded CNode: no call.
    seen.borrow_mut().clear();
    assert!(matches!(
        make_cnode(u, 7, 9, 4, 0, 0, scratch),
        Err(MakeError::Record(RecordError::Invalid))
    ));
    assert!(seen.borrow().is_empty());
}

/// Two threads make a CNode each while the record has room for one. The
/// lock is held from the checks to the record, so exactly one is made and
/// recorded, and the other is refused `Full` before any call: a `Record`
/// error never leaves a CNode made. Each round's backend yields inside the
/// retype, to widen the window a lock dropped across the calls would leave.
#[test]
fn a_full_record_refuses_before_any_call() {
    let _t = TURN.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..50 {
        install_root(Slot(ROOT), 8, 0, 0).unwrap();
        for i in 0..(MAX as u64 - 2) {
            record(&entry(0x10 + i, 8, 4, 0, 0)).unwrap();
        }
        let start = std::sync::Arc::new(std::sync::Barrier::new(2));
        let threads: Vec<_> = [0x40u64, 0x41]
            .into_iter()
            .map(|address| {
                let start = start.clone();
                std::thread::spawn(move || {
                    let seen = recorder(|_| {
                        std::thread::yield_now();
                        Answer {
                            word: 0,
                            output: vec![],
                        }
                    });
                    let scratch = cnode::plain::SlotName {
                        cnode: ROOT,
                        index: 0xff,
                        depth: 8,
                    };
                    start.wait();
                    let r = make_cnode(Untyped::from(Slot(0x30)), address, 8, 4, 0, 0, scratch);
                    let calls = seen.borrow().len();
                    (r, calls)
                })
            })
            .collect();
        let mut made = 0;
        for t in threads {
            match t.join().unwrap() {
                (Ok(()), 1) => made += 1,
                (Err(MakeError::Record(RecordError::Full)), 0) => {}
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(made, 1);
        assert_eq!(layout().len(), MAX);
    }
}

/// Threads changing and reading the record at once take turns: every
/// change lands, and every layout a reader sees is whole.
#[test]
fn changes_take_turns() {
    let _t = TURN.lock().unwrap_or_else(|e| e.into_inner());
    install_root(Slot(ROOT), 8, 0, 0).unwrap();
    let threads: Vec<_> = (0..4u64)
        .map(|t| {
            std::thread::spawn(move || {
                for k in 0..200u64 {
                    let a = 0x10 + t * 4 + k % 3;
                    record(&entry(a, 8, 4, 0, 0)).unwrap();
                    let l = layout();
                    assert!(l.len() >= 2 && l.len() <= 1 + 4 * 3);
                    assert_eq!(l.as_slice()[0], entry(0, 0, 8, 0, 0));
                    assert!(cspace::forget(a, 8));
                    assert_eq!(cspace::root(), Some(Slot(ROOT)));
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(layout().len(), 1);
}

/// Whoever suspends another thread holds the record, so that the other isn't
/// in the middle of it. On a host there is no clock, so nobody waits for it.
#[test]
fn a_held_record_keeps_everyone_out() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let _t = TURN.lock().unwrap_or_else(|e| e.into_inner());
    install_root(Slot(ROOT), 8, 0, 0).unwrap();
    let soon = Deadline::at(1);
    let held = cspace::hold(soon).expect("nobody has it");
    // Neither a second holder nor a type check gets in.
    assert!(cspace::hold(soon).is_none());
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            assert_eq!(cspace::resolve(0x10 << 56), Some((0x10, 8)));
            done.store(true, Ordering::Release);
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!done.load(Ordering::Acquire), "it got in");
        drop(held);
    });
    assert!(done.load(Ordering::Acquire));
    drop(cspace::hold(soon).expect("it is free again"));
}
