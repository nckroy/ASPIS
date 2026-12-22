// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A thread's slots: a freed one is always empty, and none is given twice.

mod common;

use aspis_session::{
    Space,
    testing::{Fault, MEMORY, Node, Op},
};
use common::{World, call, leave};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, CapOps, Channel},
    error::Outcome,
};

#[test]
fn it_owns_the_slots_it_was_given() {
    let k = Node::new().process();
    let mut slots = k.slots();
    let space = Space::new(&mut slots);
    assert_eq!((slots.available(), slots.alloc()), (0, None));
    let a = space.alloc().unwrap();
    assert_eq!(space.with(|s| s.available()), 127);
    k.object(a, MEMORY, Rights::READ, false);
    space.discard(&k, a);
    assert_eq!(k.take_ops(), [Op::Delete(a.address)]);
    // An empty slot is discarded just so: what was in it may be revoked.
    let a = space.alloc().unwrap();
    space.discard(&k, a);
    assert_eq!(k.full(), [0u64; 0]);
    assert_eq!(space.into_slots().available(), 128);
}

/// A slot that couldn't be emptied is lost, rather than given again: what
/// arrived in it later would be dropped, and nobody told.
#[test]
fn a_slot_that_isnt_empty_is_never_given_again() {
    let k = Node::new().process();
    let space = Space::new(&mut k.slots());
    let a = space.alloc().unwrap();
    k.object(a, MEMORY, Rights::READ, false);
    k.fault_at(0, Fault::Refuse);
    let discard = || space.discard(&k, a);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(discard));
    assert_eq!(r.is_err(), cfg!(debug_assertions));
    while let Some(s) = space.alloc() {
        assert_ne!(s, a);
    }
    assert_eq!(k.full(), [a.address]);
}

#[test]
fn no_call_is_made_without_three_empty_slots() {
    let w = World::new();
    let mut s = w.session();
    let opts = CallOptions::default();
    let mut all = Vec::new();
    while let Some(c) = w.space.alloc() {
        all.push(c);
    }
    for left in 0..3 {
        let e = call(&mut s, common::GIVE, &opts, 3, &[]).unwrap_err();
        e.is("internal", Outcome::Refused);
        assert_eq!(w.space.with(|s| s.available()), left);
        w.space.free(all.pop().unwrap());
    }
    assert_eq!((w.sent().len(), w.runs()), (0, 0));
    // With three, and with none besides.
    let got = call(&mut s, common::GIVE, &opts, 3, &[]).unwrap();
    assert_eq!(got.caps.len(), 3);
    call(&mut s, common::RUN, &opts, 0, &[]).unwrap_err();
    for c in got.caps {
        w.space.discard(&w.client, c);
    }
    call(&mut s, common::RUN, &opts, 0, &[]).unwrap();
    all.into_iter().for_each(|c| w.space.free(c));
    drop(s);
    w.done();
}

#[test]
fn unread_answers_of_two_channels_dont_collide() {
    let w = World::new();
    let (mut a, mut b) = (w.session(), w.session());
    leave(&mut a, common::GIVE, 3);
    leave(&mut b, common::GIVE, 2);
    leave(&mut b, common::GIVE, 1);
    // The first's are all there still, and only the last of the other's.
    assert_eq!(w.client.full().len(), 2 + 3 + 1);
    let mut badges = Vec::new();
    for c in a.take().into_iter().flatten() {
        badges.push(w.badge(c));
        a.close(c);
    }
    assert_eq!(badges, [3, 4, 5]);
    drop((a, b));
    assert_eq!(w.open(), 0);
    w.done();
}
