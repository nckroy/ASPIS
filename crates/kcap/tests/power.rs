// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C72's power capability (ADR 0081, rule 1): its encoding, and that it
//! can't be copied or minted, has no children, and can be moved and deleted.

mod common;

use common::{World, key, sl};
use kcap::cap::{Cap, Kind};
use kcap::derive::{DeriveError, derive};
use kcap::mdb;
use kcap::ops::{self, Error, MintData, copy, identify, mint, move_cap};
use kcap::rights::Rights;

/// A world with the power capability in root slot 36, a root of the tree, as
/// the kernel's boot puts it.
fn world() -> World {
    let mut w = World::new().with_control();
    mdb::insert_root(&mut w.mem, sl(36), Cap::Power);
    w.log.live.insert(key(&Cap::Power));
    w
}

#[test]
fn what_it_is() {
    let p = Cap::Power;
    assert_eq!(p.encode(), [27, 0]);
    assert_eq!(Cap::decode([27, 0]), Some(p));
    // Any other bit is refused.
    for bit in 5..64 {
        assert_eq!(Cap::decode([27 | 1 << bit, 0]), None, "bit {bit}");
    }
    for bit in 0..64 {
        assert_eq!(Cap::decode([27, 1 << bit]), None, "word 1, bit {bit}");
    }
    assert!(p.is_valid());
    assert_eq!(identify(&p), (Kind::Power, Rights::NONE));
    assert_eq!(p.object(), None);
    assert_eq!((p.masked(Rights::NONE), p.zombie()), (p, None));
    assert!(!p.has_slots() && !p.has_queue() && !p.is_binding() && !p.is_hardware_table());
    assert!(p.same_object(&p));
    assert!(!p.same_object(&Cap::IrqControl) && !Cap::IrqControl.same_object(&p));
}

#[test]
fn it_cannot_be_copied_or_minted() {
    let mut w = world();
    for children in [false, true] {
        let r = derive(&Cap::Power, children);
        assert_eq!(r, Err(DeriveError::NotDerivable));
    }
    let r = copy(&mut w.mem, sl(36), sl(40));
    assert_eq!(r, Err(Error::NotDerivable));
    for rights in [Rights::ALL, Rights::NONE] {
        for data in [MintData::None, MintData::Badge(1)] {
            let r = mint(&mut w.mem, sl(36), sl(40), rights, data);
            assert_eq!(r, Err(Error::NotDerivable), "{rights:?} {data:?}");
        }
    }
    assert!(w.empty(sl(40)));
    assert!(!mdb::has_children(&w.mem, sl(36)) && mdb::is_final(&w.mem, sl(36)));
}

#[test]
fn it_moves_and_can_be_deleted() {
    let mut w = world();
    move_cap(&mut w.mem, sl(36), sl(41)).unwrap();
    assert!(w.empty(sl(36)));
    assert_eq!(w.cap(sl(41)), Cap::Power);
    // Neither its own revocation nor that of the root beside it takes it.
    w.revoke(sl(41));
    w.revoke(sl(common::CONTROL));
    assert_eq!(w.cap(sl(41)), Cap::Power);
    w.delete(sl(41));
    assert!(w.empty(sl(41)));
    assert!(w.log.finished.contains(&Cap::Power));
    // There is no other, and nothing makes one.
    assert!((0..128).all(|i| w.cap(sl(i)) != Cap::Power));
    let r = ops::copy(&mut w.mem, sl(41), sl(42));
    assert_eq!(r, Err(Error::Empty));
}
