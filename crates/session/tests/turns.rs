// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a server that acts at times of its own needs of the loop: a turn
//! that ends at a deadline.

#[path = "common/desk.rs"]
mod desk;

use std::{cell::Cell, rc::Rc};

use aspis_session::{
    Kernel, Stop, Turn,
    testing::{Fault, Node},
};
use desk::{Client, Desk, Loop, RUN, ask, call};
use idl_rt::channel::{CallOptions, Deadline};

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

fn world() -> (Node, Desk, Client) {
    let node = Node::new();
    let desk = Desk::new(&node, Loop::Turn);
    let client = Client::new(&node, 0);
    desk.did();
    (node, desk, client)
}

/// One turn of the desk's server, made by the test.
fn turn(desk: &Desk, deadline: Option<u64>) -> Turn {
    let mut buf = [0; 960];
    let (mut server, mut shop) = (desk.server.borrow_mut(), desk.shop.borrow_mut());
    server.turn_until(&mut *shop, &mut buf, deadline)
}

#[test]
fn a_turn_ends_at_its_deadline() {
    let (node, desk, client) = world();
    for _ in 0..3 {
        let by = node.now() + 70;
        assert_eq!(turn(&desk, Some(by)), Turn::TimedOut);
        assert_eq!(node.now(), by, "it waited until then, and no longer");
        assert_eq!(desk.did(), ["recv"]);
    }
    // One that has passed doesn't wait at all.
    let now = node.now();
    for by in [0, 1, now - 1, now] {
        assert_eq!(turn(&desk, Some(by)), Turn::TimedOut);
    }
    assert_eq!(node.now(), now);
    // It serves as before, and holds nothing.
    let mut s = client.session(&desk, 0);
    call(&mut s, RUN, &NOW, ask(1), &[]).unwrap();
    drop(s);
    assert!(desk.seen.borrow().is_empty());
    desk.check();
    client.check();
}

/// What comes before the deadline ends the wait, and what waits already comes
/// even when the deadline has passed.
#[test]
fn an_advance_comes_before_the_deadline() {
    let (node, mut desk, _client) = world();
    let ec = desk.bound();
    let (k, by) = (desk.k.another(), node.now() + 50);
    node.at(node.now() + 20, move || assert!(k.advance(ec)));
    assert_eq!(turn(&desk, Some(by)), Turn::Advance(1));
    assert_eq!(node.now(), by - 30);
    assert_eq!(turn(&desk, Some(by)), Turn::TimedOut);
    assert_eq!(node.now(), by);
    assert!(desk.k.advance(ec));
    assert_eq!(turn(&desk, Some(1)), Turn::Advance(2));
    desk.check();
}

/// The deadline is for the wait. A method that takes longer runs to its end,
/// and its caller has the answer.
#[test]
fn a_deadline_ends_no_method() {
    let (node, desk, client) = world();
    let turns = Rc::new(Cell::new(0));
    let (server, shop, seen) = (desk.server.clone(), desk.shop.clone(), turns.clone());
    let clock = node.clone();
    node.serve(&desk.k, desk.endpoint, move || {
        let (mut server, mut shop) = (server.borrow_mut(), shop.borrow_mut());
        let by = clock.now() + 10;
        let t = server.turn_until(&mut *shop, &mut [0; 960], Some(by));
        assert_eq!(t, Turn::Message);
        seen.set(seen.get() + 1);
    });
    desk.shop.borrow_mut().takes = 500;
    let mut s = client.session(&desk, 0);
    let from = node.now();
    call(&mut s, RUN, &NOW, ask(1), &[]).unwrap();
    assert_eq!((node.now() - from, turns.get()), (500, 1));
    drop(s);
    desk.check();
}

/// The other ends of a receive stay what they were with a deadline.
#[test]
fn a_deadline_hides_no_other_end() {
    let (node, desk, _client) = world();
    let by = Some(node.now() + 50);
    let ends = [
        (Fault::CancelBefore, Turn::Stop(Stop::Canceled)),
        (Fault::Gone, Turn::Stop(Stop::EndpointGone)),
        (Fault::TimeOutBefore, Turn::TimedOut),
        (Fault::Refuse, Turn::Stop(Stop::Broken)),
    ];
    for (fault, end) in ends {
        desk.k.fault_at(0, fault);
        assert_eq!(turn(&desk, by), end, "{fault:?}");
    }
}
