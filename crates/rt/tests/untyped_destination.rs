// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The untyped pool tells a stale piece from a bad destination
//! (`aspis_rt::untyped`, "Stale entries"): the kernel refuses both with
//! `invalid_capability` or `wrong_kind`, so the pool asks `cnode/identify`
//! of the piece, through the CNode record, before it spends it. A test
//! binary of its own, since the record is the process's.

mod common;

use aspis_kil_format::word::Error;
use aspis_object_id::well_known as wk;
use aspis_rt::abi::{cnode_v1, untyped_v1};
use aspis_rt::cspace;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::{AllocError, Object, Pool};
use common::{Answer, recorder};
use idl_rt::kernel::Slot;

/// The root CNode, a spawned process's shape: radix 8, guard size 56.
const ROOT: u64 = 1;

/// A destination slot of the root at `offset`.
fn dest(offset: u64) -> CSlot {
    CSlot {
        root: ROOT,
        address: offset,
        index: offset,
        depth: 64,
        node_index: 0,
        node_depth: 0,
        offset,
    }
}

/// A destination the kernel refuses with `code`, whichever piece retypes.
const BAD: u64 = 200;

/// A backend: pieces 80 to 83, of which `gone` are empty slots. A retype
/// from a gone piece is refused `invalid_capability`; one into [`BAD`] is
/// refused with `code`; identify reports an untyped piece or an empty
/// slot.
fn kernel(gone: &'static [u64], code: u16) -> std::rc::Rc<std::cell::RefCell<Vec<common::Seen>>> {
    recorder(move |c| match (c.interface, c.method) {
        (untyped_v1::INTERFACE, untyped_v1::retype::INDEX) => {
            let word = if gone.contains(&c.target) {
                Error::own(4).word()
            } else if c.input[5] == BAD {
                Error::own(code).word()
            } else {
                0
            };
            Answer {
                word,
                output: vec![],
            }
        }
        (cnode_v1::INTERFACE, cnode_v1::identify::INDEX) => {
            assert_eq!(c.target, ROOT);
            assert_eq!(c.input[1], 64, "the depth an invocation stops at");
            let kind = if gone.contains(&c.input[0]) {
                0
            } else {
                u64::from(wk::KERNEL_UNTYPED)
            };
            Answer {
                word: 0,
                output: vec![kind, 0],
            }
        }
        other => panic!("{other:?}"),
    })
}

fn pool() -> Pool<4> {
    let mut p = Pool::new();
    for a in 80..84 {
        assert!(p.add(a, 12, false));
    }
    p
}

#[test]
fn a_bad_destination_spends_no_piece() {
    cspace::install_root(Slot(ROOT), 8, 56, 0).unwrap();
    for code in [4, 5] {
        let seen = kernel(&[], code);
        let mut p = pool();
        let r = p.retype(Object::Thread, 1, &dest(BAD));
        assert!(matches!(r, Err(AllocError::Retype(_))), "{code}: {r:?}");
        assert!(p.pieces().all(|e| e.3), "{code}: every piece kept");
        let calls: Vec<(u16, u64)> = seen
            .borrow()
            .iter()
            .map(|c| (c.interface, c.target))
            .collect();
        assert_eq!(
            calls,
            [(untyped_v1::INTERFACE, 80), (cnode_v1::INTERFACE, ROOT)],
            "{code}: one retype, one identify"
        );
        // A good destination then uses the first piece.
        assert_eq!(p.retype(Object::Thread, 1, &dest(9)).unwrap(), 0);
    }

    // A piece that is gone is spent, and the next used.
    let seen = kernel(&[80, 81], 5);
    let mut p = pool();
    assert_eq!(p.retype(Object::Thread, 1, &dest(9)).unwrap(), 2);
    let usable: Vec<bool> = p.pieces().map(|e| e.3).collect();
    assert_eq!(usable, [false, false, true, true]);
    assert_eq!(
        seen.borrow().len(),
        5,
        "two retypes and identifies, one retype"
    );
    // And a bad destination after it still costs nothing.
    assert!(matches!(
        p.retype(Object::Thread, 1, &dest(BAD)),
        Err(AllocError::Retype(_))
    ));
    assert_eq!(p.pieces().filter(|e| e.3).count(), 2);
}

#[test]
fn sizes_the_watermark_cant_hold_are_refused() {
    let mut p: Pool<4> = Pool::new();
    assert!(!p.add(1, 11, false));
    assert!(!p.add(1, 48, false));
    assert!(!p.add(1, 64, false));
    assert!(p.add(1, 12, false));
    assert!(p.add(2, 47, true));
    assert_eq!(p.len(), 2);
}
