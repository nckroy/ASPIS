// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a server that acts at times of its own needs of the loop (C83): a
//! turn that ends at a deadline, whose account the last message was on, and a
//! one-way call that goes only to a server that waits.

#[path = "common/desk.rs"]
mod desk;

use std::{cell::Cell, rc::Rc};

use aspis_call::header::Message;
use aspis_session::{
    Kernel, Stop, Turn,
    testing::{Fault, Node, Op, Sent},
};
use desk::{Client, Desk, Loop, NOTE, PEEK, RUN, ask, call};
use idl_rt::{
    channel::{CallOptions, Deadline},
    error::Outcome,
};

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
    server.turn_until(&mut shop, &mut buf, deadline)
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
        let t = server.turn_until(&mut shop, &mut [0; 960], Some(by));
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

#[test]
fn the_last_payer_is_the_messages() {
    let (node, desk, client) = world();
    let last = || desk.server.borrow().last_payer();
    assert_eq!(last(), None);
    let mut mine = client.session(&desk, 0);
    let mut other = client.session(&desk, 1);
    call(&mut mine, RUN, &NOW, ask(1), &[]).unwrap();
    // The turn after it, with nothing to receive, brought no message.
    assert_eq!(last(), None);

    // A server that looks after each turn, as one that charges for it does.
    let seen = Rc::new(std::cell::RefCell::new(Vec::new()));
    let (server, shop, to) = (desk.server.clone(), desk.shop.clone(), seen.clone());
    node.serve(&desk.k, desk.endpoint, move || {
        let (mut server, mut shop) = (server.borrow_mut(), shop.borrow_mut());
        assert_eq!(server.turn(&mut shop, &mut [0; 960]), Turn::Message);
        to.borrow_mut().push(server.last_payer());
    });
    let took = || std::mem::take(&mut *seen.borrow_mut());
    let (a, b) = (Some(desk.accounts[0]), Some(desk.accounts[1]));
    call(&mut mine, RUN, &NOW, ask(1), &[]).unwrap();
    call(&mut other, PEEK, &NOW, ask(1), &[]).unwrap();
    call(&mut mine, NOTE, &NOW, ask(1), &[]).unwrap();
    assert_eq!(took(), [a, b, a]);

    // One that can't be read at all, and one that is refused.
    let k = &client.k;
    let three = [101, 102, 103].map(|i| k.slot(i));
    for octets in [&[][..], &[0xff; 7], &[0; 960]] {
        let _ = k.call(*mine.cap(), octets, &[None; 3], &three, Some(k.now() + 5));
        assert_eq!(took(), [a], "{} octets", octets.len());
    }
    // The close of a session is its own account's, though it ends it.
    let copy = k.slot(100);
    k.copy(*other.cap(), copy, idl_rt::cap::Rights(15)).unwrap();
    drop(other);
    assert_eq!(took(), [b]);
    // The kernel's messages are nobody's, and so are those of no session.
    for badge in [0, aspis_call::badge::Badge::kernel(9).unwrap().0] {
        let to = client.process.space.alloc().unwrap();
        node.give(
            (&desk.k, desk.endpoint),
            (k, to),
            idl_rt::cap::Rights(14),
            badge,
        );
        let _ = k.call(to, &[1; 32], &[None; 3], &three, Some(k.now() + 5));
        assert_eq!(took(), [None], "badge {badge:#x}");
        if badge != 0 {
            // The reply object holds what nobody answers, until its caller
            // stops waiting.
            node.pass(10);
        }
        client.delete(to);
    }
    drop(mine);
}

fn sent(client: &Client) -> Vec<Sent> {
    let ops = client.k.take_ops().into_iter();
    let of = |op| match op {
        Op::Send(s) => Some(s),
        _ => None,
    };
    ops.filter_map(of).collect()
}

/// A one-way call at once: it goes to a server that waits, and says so. When
/// none does, nothing is sent, and it says that. The message's own deadline
/// stays as the caller gave it.
#[test]
fn a_one_way_call_at_once_goes_or_says_that_it_did_not() {
    let (node, desk, client) = world();
    let mut s = client.session(&desk, 0);
    s.set_at_once(true);
    sent(&client);
    let by = node.now() + 5_000;
    let opts = CallOptions::new(Deadline::At(by));
    call(&mut s, NOTE, &opts, ask(3), &[]).unwrap();
    assert_eq!(desk.shop.borrow().total, 1);
    let one = sent(&client);
    assert_eq!((one.len(), one[0].deadline), (1, Some(1)));
    let Ok(Message::Request(r)) = Message::decode(&one[0].octets) else {
        panic!("a request");
    };
    assert_eq!(r.head.deadline, by);

    // Nobody waits: it is over at once.
    let turn = {
        desk.stop();
        let from = node.now();
        let r = call(&mut s, NOTE, &opts, ask(3), &[]).unwrap_err();
        r.is("deadline_passed", Outcome::Unreachable);
        assert_eq!(node.now(), from);
        desk.serve(Loop::Turn);
        desk.shop.borrow().total
    };
    assert_eq!(turn, 1, "nothing was sent");
    assert_eq!(sent(&client).len(), 1);

    // A call that waits for an answer is as ever.
    call(&mut s, RUN, &opts, ask(1), &[]).unwrap();
    // With none of the message's own to come, nothing is sent.
    let late = CallOptions::new(Deadline::At(node.now()));
    let r = call(&mut s, NOTE, &late, ask(3), &[]).unwrap_err();
    r.is("deadline_passed", Outcome::Unreachable);
    assert!(sent(&client).is_empty());

    // Without it, a one-way call waits for its server.
    s.set_at_once(false);
    desk.stop();
    let (from, by) = (node.now(), node.now() + 300);
    let r = call(
        &mut s,
        NOTE,
        &CallOptions::new(Deadline::At(by)),
        ask(3),
        &[],
    );
    r.unwrap_err().is("deadline_passed", Outcome::Unreachable);
    assert_eq!(node.now() - from, 300);
    desk.serve(Loop::Turn);
    drop(s);
    desk.check();
    client.check();
}

/// A server that is in the middle of another message doesn't wait in a
/// receive.
#[test]
fn a_busy_server_is_not_one_that_waits() {
    let (node, desk, client) = world();
    let other = Client::new(&node, 1);
    let mut busy = client.session(&desk, 0);
    let mut s = other.session(&desk, 1);
    s.set_at_once(true);
    desk.shop.borrow_mut().takes = 100;
    let got = Rc::new(Cell::new(None));
    let to = got.clone();
    let from = node.now();
    node.at(from + 50, move || {
        let opts = CallOptions::new(Deadline::At(from + 10_000));
        let r = call(&mut s, NOTE, &opts, ask(3), &[]);
        to.set(Some(r.map(|_| ()).map_err(|e| e.outcome)));
        // Its close would wait for the server from inside its own turn.
        std::mem::forget(s);
    });
    call(&mut busy, RUN, &NOW, ask(1), &[]).unwrap();
    assert_eq!(got.take(), Some(Err(Outcome::Unreachable)));
    assert_eq!(desk.shop.borrow().total, 1);
}
