// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The runtime in the root server's capability space (kernel
//! specification, "What the root server receives"): a root CNode of radix
//! 7 behind a 50-bit guard, so a root slot resolves after 57 bits; the
//! bridge in root slot 34, a copy of the root with no guard; and the boot
//! pieces in untyped CNodes from root slot 16, piece k at `(16 << 7) + k`.
//! The runtime records only the root, as its start does. A test binary of
//! its own, since the record is the process's.
//!
//! The backend answers as the kernel's lookups do (`kcap::lookup`): a
//! CNode operation names a slot at exactly its depth, an invocation stops
//! at the first capability that isn't a CNode, and a destination is a
//! slot at exactly 64 bits.

mod common;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use aspis_kil_format::word::Error;
use aspis_object_id::well_known as wk;
use aspis_rt::abi::{cnode_v1, untyped_v1};
use aspis_rt::cspace;
use aspis_rt::identify::identify;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::untyped::{AllocError, Pool};
use aspis_startup_block::SelfRecord;
use common::{Answer, Seen, recorder};
use idl_rt::kernel::Slot;
use idl_rt::meta::Kind;

/// SELF's root CNode: root slot 1 through the bridge.
const ROOT: u64 = (34 << 7) | 1;
/// `invalid_capability`.
const INVALID_CAPABILITY: u16 = 4;

/// The root server's SELF.
fn self_record() -> SelfRecord {
    SelfRecord {
        root_cnode: ROOT,
        radix: 7,
        guard_size: 50,
        address_space: 3 << 7,
        main_thread: 2 << 7,
        main_sc: 5 << 7,
        first_free: 38 << 7,
        ..SelfRecord::default()
    }
}

/// Piece `k`'s address, in the untyped CNodes.
const fn piece(k: u64) -> u64 {
    (16 << 7) + k
}

/// What a root slot holds: its kind, and whether it is a CNode of radix 7
/// and no guard, which a lookup continues into with the last 7 bits.
fn root_slot(r: u64, made: &BTreeSet<u64>) -> Option<(u16, bool)> {
    match r {
        1 => Some((wk::KERNEL_CNODE, false)),
        7 => Some((wk::KERNEL_JOB, false)),
        16 | 17 | 34 => Some((wk::KERNEL_CNODE, true)),
        // A CNode of radix 4: a lookup through it never ends at 64 bits
        // with these addresses' shape, so identify can't name its slots.
        18 => Some((wk::KERNEL_CNODE, false)),
        r if made.contains(&r) => Some((wk::KERNEL_MEMORY, false)),
        _ => None,
    }
}

/// The kernel's model: `gone` pieces are empty slots; `made` root slots
/// hold the memory objects `make_memory` made.
struct Space {
    gone: BTreeSet<u64>,
    made: BTreeSet<u64>,
}

impl Space {
    /// The kind in the slot a CNode operation names at `index`, `depth`:
    /// None for a lookup error, Some(0) for an empty slot.
    fn named(&self, index: u64, depth: u8) -> Option<u16> {
        match depth {
            57 if index >> 7 == 0 => Some(root_slot(index, &self.made).map_or(0, |s| s.0)),
            64 if index >> 14 == 0 => {
                let r = (index >> 7) & 127;
                let low = index & 127;
                match (r, root_slot(r, &self.made)) {
                    (34, _) => Some(root_slot(low, &self.made).map_or(0, |s| s.0)),
                    (16 | 17, _) => {
                        let k = (r - 16) * 128 + low;
                        Some(if self.gone.contains(&piece(k)) {
                            0
                        } else {
                            wk::KERNEL_UNTYPED
                        })
                    }
                    // A capability that isn't a CNode, or an empty slot,
                    // with 7 bits left: a depth mismatch.
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The kind an invocation of `address` reaches, or None.
    fn invoked(&self, address: u64) -> Option<u16> {
        if address >> 14 != 0 {
            return None;
        }
        let r = (address >> 7) & 127;
        match root_slot(r, &self.made) {
            Some((_, true)) => self.named(address, 64).filter(|&k| k != 0),
            Some((k, false)) => Some(k),
            None => None,
        }
    }
}

/// What the test has a pager's object made with: its endpoint, its pages, the
/// time for a page, and no flags.
const PAGER: [u64; 4] = [(34 << 7) | 1, 700, 5_000, 0];

fn refuse(code: u16) -> Answer {
    Answer {
        word: Error::own(code).word(),
        output: vec![],
    }
}

/// Installs the model's backend.
fn kernel(space: Rc<RefCell<Space>>) -> Rc<RefCell<Vec<Seen>>> {
    recorder(move |c| {
        let mut s = space.borrow_mut();
        match (c.interface, c.method) {
            (untyped_v1::INTERFACE, untyped_v1::make_memory::INDEX) => {
                if s.invoked(c.target) != Some(wk::KERNEL_UNTYPED) {
                    return refuse(INVALID_CAPABILITY);
                }
                // The destination, at exactly 64 bits: an empty root slot
                // through the bridge.
                let dest = c.input[1];
                if s.named(dest, 64) != Some(0) || dest >> 7 != 34 {
                    return refuse(INVALID_CAPABILITY);
                }
                s.made.insert(dest & 127);
                Answer::default()
            }
            (untyped_v1::INTERFACE, untyped_v1::make_pager::INDEX) => {
                if s.invoked(c.target) != Some(wk::KERNEL_UNTYPED) {
                    return refuse(INVALID_CAPABILITY);
                }
                assert_eq!(c.input[..4], PAGER, "the arguments, in their order");
                assert_eq!(s.named(c.input[4], 64), Some(0), "an empty slot");
                s.made.insert(c.input[4] & 127);
                Answer::default()
            }
            (cnode_v1::INTERFACE, cnode_v1::identify::INDEX) => {
                assert_eq!(c.target, ROOT, "through SELF's root CNode");
                match s.named(c.input[0], c.input[1] as u8) {
                    Some(kind) => Answer {
                        word: 0,
                        output: vec![u64::from(kind), 0xf],
                    },
                    None => refuse(INVALID_CAPABILITY),
                }
            }
            other => panic!("{other:?}"),
        }
    })
}

fn pool(pieces: &[u64]) -> Pool<4> {
    let mut p = Pool::new();
    for &a in pieces {
        assert!(p.add(a, 12, false));
    }
    p
}

/// The calls, by interface and method, and identify's depth.
fn calls(seen: &Rc<RefCell<Vec<Seen>>>) -> Vec<(u16, u64)> {
    seen.borrow()
        .iter()
        .map(|c| {
            if c.interface == cnode_v1::INTERFACE {
                (c.interface, c.input[1])
            } else {
                (c.interface, c.target)
            }
        })
        .collect()
}

#[test]
fn the_root_servers_pool_slots_and_identify() {
    let s = self_record();
    cspace::install_root(Slot(ROOT), 7, 50, 0).unwrap();
    let space = Rc::new(RefCell::new(Space {
        gone: BTreeSet::new(),
        made: BTreeSet::new(),
    }));
    let seen = kernel(space.clone());

    // A bad destination, a root slot's own address, which stops after 57
    // bits: refused, and no piece spent. Identify names the piece at depth
    // 64, through its untyped CNode, which the record doesn't hold.
    let mut p = pool(&[piece(0), piece(1), piece(130), piece(3)]);
    let bad = CSlot {
        root: ROOT,
        address: 36 << 7,
        index: 36,
        depth: 57,
        node_index: 0,
        node_depth: 0,
        offset: 36,
    };
    let r = p.make_memory(1, &bad);
    assert!(matches!(r, Err(AllocError::Retype(_))), "{r:?}");
    assert!(p.pieces().all(|e| e.3), "every piece kept");
    assert_eq!(
        calls(&seen),
        [(untyped_v1::INTERFACE, piece(0)), (cnode_v1::INTERFACE, 64)]
    );

    // The slots SELF gives are the bridge's: a destination at 64 bits.
    let mut slots = Slots::from_self(&s).unwrap();
    let first = slots.alloc().unwrap();
    assert_eq!(first.address, (34 << 7) | 38);
    assert_eq!(p.make_memory(1, &first), Ok(0));
    assert!(space.borrow().made.contains(&38));

    // Pieces gone from their slots are spent, and the next used: each
    // costs a make and one identify, at depth 64.
    space.borrow_mut().gone.extend([piece(1), piece(130)]);
    seen.borrow_mut().clear();
    let second = slots.alloc().unwrap();
    let mut q = pool(&[piece(1), piece(130), piece(3)]);
    assert_eq!(q.make_memory(1, &second), Ok(2));
    let usable: Vec<bool> = q.pieces().map(|e| e.3).collect();
    assert_eq!(usable, [false, false, true]);
    assert_eq!(seen.borrow().len(), 5);
    assert!(
        calls(&seen)
            .iter()
            .all(|&(i, d)| i != cnode_v1::INTERFACE || d == 64)
    );

    // A pager's object is made as a plain one is, and spends pieces alike.
    let paged = slots.alloc().unwrap();
    let mut r = pool(&[piece(130), piece(3)]);
    let [endpoint, pages, timeout, _] = PAGER;
    assert_eq!(r.make_pager(endpoint, pages, timeout, &paged), Ok(1));
    let usable: Vec<bool> = r.pieces().map(|e| e.3).collect();
    assert_eq!(usable, [false, true]);

    // A piece behind a CNode the record doesn't hold, which identify
    // can't name at 64 bits and finds a CNode at 57: the pool can't tell,
    // so it keeps the piece and returns the refusal.
    seen.borrow_mut().clear();
    let mut odd = pool(&[(18 << 7) | 1]);
    let third = slots.alloc().unwrap();
    let r = odd.make_memory(1, &third);
    assert!(matches!(r, Err(AllocError::Retype(_))), "{r:?}");
    assert!(odd.pieces().all(|e| e.3), "the piece kept");
    assert_eq!(
        calls(&seen),
        [
            (untyped_v1::INTERFACE, (18 << 7) | 1),
            (cnode_v1::INTERFACE, 64),
            (cnode_v1::INTERFACE, 57)
        ]
    );

    // Identify names what an invocation reaches: a CAPS address through
    // the bridge and a piece at 64 bits; a root slot's own address at the
    // root's 57.
    let job = Some(Kind::Object("aspis.kernel.job"));
    assert_eq!(identify((34 << 7) | 7).unwrap().map(|i| i.kind), job);
    assert_eq!(
        identify(piece(3)).unwrap().map(|i| i.kind),
        Some(Kind::Object("aspis.kernel.untyped"))
    );
    seen.borrow_mut().clear();
    assert_eq!(identify(7 << 7).unwrap().map(|i| i.kind), job);
    assert_eq!(
        calls(&seen),
        [(cnode_v1::INTERFACE, 64), (cnode_v1::INTERFACE, 57)]
    );

    // A CNode found only at 57 bits is one an invocation walks into and
    // fails in: no capability. Through the bridge, the root CNode itself.
    let cnode = Some(Kind::Object("aspis.kernel.cnode"));
    assert_eq!(identify(1 << 7).unwrap(), None);
    assert_eq!(identify((18 << 7) | 1).unwrap(), None);
    assert_eq!(identify(ROOT).unwrap().map(|i| i.kind), cnode);
}
