// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two network servers with the code of their threads, between real clients
//! and real managers (C29). Everything is a process of one fake kernel,
//! `aspis_session::testing::Node`, whose count also moves the network.
//!
//! The managers are `crates/session`'s own test server, with methods of
//! every kind.

#[path = "../../session/tests/common/desk.rs"]
mod desk;
mod nodes;
#[path = "threads/site.rs"]
mod site;

use std::cell::Cell;

use aspis_interfaces::aspis::rpc::peers::v1::{errors, methods, types::NodeState};
use aspis_object_id::{ObjectId, well_known};
use aspis_rt::slots::CSlot;
use aspis_session::testing::{Fault, Op, Thread};
use aspis_session::{Binder, Kernel, NotBound, Session, Until, Want};
use desk::{
    COUNTER, Client, Is, LEND, OPEN, PEEK, RUN, SHOW, TAKE, VIEW, WATCH, ask, call, long, mixed,
};
use idl_rt::{
    cap::CapArg,
    channel::{CallOptions, Deadline},
    error::{CallError, Outcome},
    view::Unknown,
};
use nodes::BAD;
use site::Town;

const A: usize = 0;
const B: usize = 1;

thread_local! {
    /// The next slot for a client's buffer.
    static BUFFER: Cell<u64> = const { Cell::new(20) };
}

/// A call that has this long.
fn within(town: &Town, counts: u64) -> CallOptions {
    CallOptions {
        deadline: Deadline::At(town.node.now() + counts),
        again: None,
    }
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The two nodes, and a client at the first with a session of the second's
/// manager and the capability that it was bound on.
fn bound() -> (Town, Client, CSlot, desk::Wide) {
    let town = Town::new();
    let mut client = Client::new(&town.node, 0);
    let grant = town.sides[A].node(&mut client, town.id(B)).unwrap();
    let far = bind(&town, &mut client, grant).unwrap();
    (town, client, grant, far)
}

/// Binds the other node's manager, with what long messages need.
fn bind(
    town: &Town,
    client: &mut Client,
    grant: CSlot,
) -> Result<desk::Wide, (&'static str, Outcome)> {
    let caller = desk::caller(&client.k, client.process.space, desk::PREFIXES[0]);
    let mut b = Binder::new(&caller, grant);
    let until = Until::At(town.node.now() + 20_000);
    let mut s = match b.bind_with(&Want::all(&COUNTER, "far"), until) {
        Ok(s) => s,
        Err(NotBound::Call(e)) => {
            let name = e.rpc().and_then(|e| e.name()).unwrap_or("its own");
            return Err((name, e.outcome));
        }
        Err(e) => panic!("{e:?}"),
    };
    let slot = BUFFER.with(|n| n.replace(n.get() + 1));
    assert!(s.set_long(Some(client.long(slot))).is_none());
    Ok(s)
}

#[test]
fn a_bind_and_a_call_each_way() {
    let town = Town::new();
    for side in [A, B] {
        let mut client = Client::new(&town.node, side);
        let grant = town.sides[side].node(&mut client, town.id(1 - side));
        let mut far = bind(&town, &mut client, grant.unwrap()).unwrap();
        for n in 1..4 {
            let got = call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap();
            assert_eq!(got.run, n);
        }
        call(&mut far, PEEK, &within(&town, 5_000), ask(0), &[]).unwrap();
        assert_eq!(town.managers[1 - side].shop.borrow().most(), 1);
        assert!(town.has_session(1 - side));
        // Its drop closes it, and the manager hears of it.
        drop(far);
        town.run_for(1_000);
        assert!(!town.has_session(1 - side));
    }
    town.rest([1, 1]);
}

#[test]
fn bodies_of_each_length() {
    let (town, _client, _, mut far) = bound();
    for n in [0, 4, 928, 929, 952, 953, 4_096, 9_999, 10_000] {
        let body = desk::octets(n as u32, n);
        let got = long(&mut far, VIEW, &within(&town, 5_000), &body);
        assert_eq!(got.unwrap(), mixed(&body), "{n}");
        // The longest answer to the shortest request.
        let ask = (n as u32).to_be_bytes();
        let got = long(&mut far, SHOW, &within(&town, 5_000), &ask);
        assert_eq!(got.unwrap().len(), n);
    }
    drop(far);
    town.rest([1, 0]);
}

#[test]
fn a_long_answer_that_nobody_can_read() {
    let (town, _client, _, mut far) = bound();
    let body = 5_000_u32.to_be_bytes();
    // The memory of the manager is gone when the worker maps it.
    for k in town.sides[B].worker_threads() {
        k.before(|op| matches!(op, Op::Map { .. }), || Some(Fault::Gone));
    }
    let no = long(&mut far, SHOW, &within(&town, 5_000), &body).unwrap_err();
    no.is("indeterminate", Outcome::Indeterminate);
    assert_eq!(town.managers[B].shop.borrow().total, 1);
    drop(far);
    town.rest([1, 0]);
}

#[test]
fn a_client_gives_up() {
    let (town, client, _, mut far) = bound();
    // The manager is busy with something else for a while.
    town.managers[B].stop();
    let k = client.k.clone();
    town.node.at(town.node.now() + 500, move || k.cancel());
    // The worker waits for as long as the call had. In this kernel the
    // client's own wait ends no sooner, since it is around the worker's.
    let no = call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap_err();
    no.is("canceled", Outcome::Indeterminate);
    town.run_for(2_000);
    assert_eq!(town.sides[A].held().waiting, 0);
    assert_eq!(town.sides[B].held().workers, 0);
    town.managers[B].serve(desk::Loop::Turn);
    let got = call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap();
    assert_eq!(got.run, 1, "the first one never ran");
    // The other node hears nothing.
    town.net.cut.set(true);
    let (start, k) = (town.node.now(), client.k.clone());
    town.node.at(start + 500, move || k.cancel());
    let no = call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap_err();
    no.is("canceled", Outcome::Indeterminate);
    assert_eq!(town.node.now(), start + 500);
    assert_eq!(town.sides[A].held().waiting, 0);
    town.net.cut.set(false);
    drop(far);
    town.rest([1, 0]);
}

#[test]
fn a_client_that_ends() {
    let (town, mut client, grant, mut far) = bound();
    town.sides[A].client_ends();
    let no = call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap_err();
    no.is("session_ended", Outcome::Unreachable);
    let no = bind(&town, &mut client, grant).err().unwrap();
    assert_eq!(no, ("session_ended", Outcome::Unreachable));
    town.run_for(1_000);
    assert!(!town.has_session(B));
    town.rest([0, 0]);
}

#[test]
fn a_manager_that_ends() {
    let (town, mut client, grant, mut far) = bound();
    let m = &town.managers[B];
    assert!(m.k.revoke(m.endpoint) && m.k.delete(m.endpoint));
    let no = call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap_err();
    no.is("session_ended", Outcome::Unreachable);
    let no = bind(&town, &mut client, grant).err().unwrap();
    assert_eq!(no, ("unreachable", Outcome::Unreachable));
    drop(far);
    town.rest([1, 0]);
}

#[test]
fn a_manager_that_ends_while_it_runs() {
    let (town, _client, _, mut far) = bound();
    for k in town.sides[B].worker_threads() {
        k.fault([Fault::Exit]);
    }
    let no = call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap_err();
    no.is("indeterminate", Outcome::Indeterminate);
    // Its sessions are over, and the client's is too.
    town.run_for(100);
    let no = call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap_err();
    no.is("session_ended", Outcome::Unreachable);
    drop(far);
    town.rest([1, 0]);
}

#[test]
fn the_kernels_objects_and_streams_stay_at_their_node() {
    let (town, client, _, mut far) = bound();
    let manager = &town.managers[B];
    call(&mut far, PEEK, &within(&town, 5_000), ask(0), &[]).unwrap();
    let has = manager.k.full().len();
    for (method, n) in [(LEND, 1), (WATCH, 0)] {
        let no = call(&mut far, method, &within(&town, 5_000), ask(n), &[]).unwrap_err();
        no.is("capability_not_remotable", Outcome::Failed);
    }
    assert_eq!(manager.streams(), 0);
    let memory = [(Is::Object, CapArg::Share(&client.memory))];
    let no = call(&mut far, TAKE, &within(&town, 5_000), ask(0), &memory).unwrap_err();
    no.is("capability_not_remotable", Outcome::Unreachable);
    // What the manager gave is gone once its answers are too old to be asked
    // for again.
    town.run_for(10_000);
    call(&mut far, PEEK, &within(&town, 5_000), ask(0), &[]).unwrap();
    assert!(manager.k.full().len() <= has);
    drop(far);
    town.rest([1, 0]);
}

/// A session of each node's goes to the other, and is called from there.
#[test]
fn sessions_both_ways() {
    let (town, client, _, mut far) = bound();
    let has = |side: usize| town.managers[side].k.full().len();
    let before = [has(A), has(B)];
    // One that the client has at its own node.
    let own = client.cap(&town.managers[A], 0);
    town.managers[B].shop.borrow_mut().keeps = true;
    let args = [(Is::Own, CapArg::Move(own))];
    call(&mut far, TAKE, &within(&town, 5_000), ask(0), &args).unwrap();
    town.managers[B].shop.borrow_mut().keeps = false;
    let kept = town.managers[B].shop.borrow_mut().kept.pop().unwrap();
    let h = [town.sides[A].held(), town.sides[B].held()];
    assert_eq!((h[A].exports, h[B].imports), (1, 1));
    // The other node's program calls it, as if it were at home, and opens
    // another there.
    let b = &town.managers[B];
    let caller = desk::caller(&b.k, b.process.space, desk::PREFIXES[1]);
    let open = |cap| Session::<Thread>::new(&caller, cap, 0);
    let mut near = open(kept);
    for n in 1..3 {
        let got = call(&mut near, RUN, &within(&town, 5_000), ask(0), &[]).unwrap();
        assert_eq!(got.run, n);
    }
    let got = call(&mut near, OPEN, &within(&town, 5_000), ask(0), &[]).unwrap();
    let mut more = open(got.caps[0]);
    call(&mut more, RUN, &within(&town, 5_000), ask(0), &[]).unwrap();
    drop(more);
    // It gives a new badge of it back to the client, which gets one of its
    // own node's manager.
    b.shop.borrow_mut().elsewhere = Some(near.into_cap());
    let got = call(&mut far, LEND, &within(&town, 5_000), ask(2), &[]).unwrap();
    let mut home = client.open(got.caps[0]);
    let got = call(&mut home, PEEK, &within(&town, 5_000), ask(0), &[]).unwrap();
    assert_eq!(got.run, town.managers[A].shop.borrow().total);
    drop(home);
    drop(open(b.shop.borrow_mut().elsewhere.take().unwrap()));
    assert_eq!(town.managers[A].shop.borrow().most(), 1);
    // A session of the other manager's comes to the client.
    let got = call(&mut far, OPEN, &within(&town, 5_000), ask(0), &[]).unwrap();
    let mut second = client.open(got.caps[0]);
    let got = call(&mut second, PEEK, &within(&town, 5_000), ask(0), &[]).unwrap();
    assert_eq!(got.run, town.managers[B].shop.borrow().total);
    drop(second);
    drop(far);
    // The other node keeps what it gave back for as long as the client may
    // ask again.
    town.run_for(5_000);
    town.rest([1, 0]);
    let after = [has(A), has(B)];
    assert!(
        after[A] <= before[A] && after[B] <= before[B],
        "{before:?} {after:?}"
    );
}

#[test]
fn an_engine_without_a_slot_left() {
    let (town, mut client, _, mut far) = bound();
    let mut peers = town.sides[A].peers(&mut client, 2, None);
    let space = town.sides[A].space;
    let all: Vec<_> = std::iter::from_fn(|| space.alloc()).collect();
    let body = desk::octets(1, 5_000);
    let no = long(&mut far, VIEW, &within(&town, 5_000), &body).unwrap_err();
    no.is("no_memory", Outcome::Refused);
    let node = town.id(B).octets();
    let req = methods::node::Request {
        node,
        unknown_: u(),
    };
    let no = name(&peers.node(&NOW, req).unwrap_err());
    assert_eq!(no.0, "no_memory");
    // A call that brings nothing needs none.
    call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap();
    all.into_iter().for_each(|s| space.free(s));
    let got = long(&mut far, VIEW, &within(&town, 5_000), &body).unwrap();
    assert_eq!(got, mixed(&body));
    drop(far);
    town.rest([1, 0]);
}

// ---- aspis.rpc.peers/1 ----------------------------------------------------------

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

fn name(e: &CallError<'_, errors::Error<'_>>) -> (&'static str, Outcome) {
    let name = e.rpc().and_then(|e| e.name());
    (name.unwrap_or("its own"), e.outcome)
}

#[test]
fn the_nodes_that_there_are() {
    let town = Town::new();
    let site = &town.sides[A];
    let mut client = Client::new(&town.node, 0);
    let mut all = site.peers(&mut client, 1, None);
    let of = |id: ObjectId| methods::state::Request {
        node: id.octets(),
        unknown_: u(),
    };
    let get = |id: ObjectId| methods::node::Request {
        node: id.octets(),
        unknown_: u(),
    };
    let there = town.id(B);
    let points = methods::wait_points::Request { unknown_: u() };
    let mut got = all.wait_points(&NOW, points).unwrap();
    let changed = got.caps.take(got.reply.changed).unwrap();
    let before = client.k.count(changed).unwrap();
    assert!(!client.k.advance(changed), "it may only be read");

    let state = all.state(&NOW, of(there)).unwrap().state;
    assert_eq!(state, NodeState::IDLE);
    let state = all.state(&NOW, of(BAD.id)).unwrap().state;
    assert_eq!(state, NodeState::NO_ADDRESS);
    let itself = well_known::reserved(0x022c).unwrap();
    for id in [town.id(A), itself] {
        let refused = ("no_such_object", Outcome::Refused);
        assert_eq!(name(&all.state(&NOW, of(id)).unwrap_err()), refused);
        assert_eq!(name(&all.node(&NOW, get(id)).unwrap_err()), refused);
    }

    // The same capability, however often it is asked for.
    let mut take = || {
        let mut got = all.node(&NOW, get(there)).unwrap();
        got.caps.take(got.reply.bind).unwrap()
    };
    let (one, two) = (take(), take());
    assert_eq!(client.badge(one), client.badge(two));
    client.delete(two);

    let far = bind(&town, &mut client, one).unwrap();
    assert!(client.k.count(changed).unwrap() > before);
    let state = all.state(&NOW, of(there)).unwrap().state;
    assert_eq!(state, NodeState::CONNECTED);

    // A grant for one node.
    let mut one = site.peers(&mut client, 2, Some(there.octets()));
    let state = one.state(&NOW, of(there)).unwrap().state;
    assert_eq!(state, NodeState::CONNECTED);
    let no = name(&one.state(&NOW, of(BAD.id)).unwrap_err());
    assert_eq!(no.0, "no_such_object");
    let no = name(&one.node(&NOW, get(BAD.id)).unwrap_err());
    assert_eq!(no.0, "no_such_object");

    // An engine that doesn't answer in time.
    site.main.fault([Fault::TimeOutBefore]);
    let no = name(&all.state(&NOW, of(there)).unwrap_err());
    assert_eq!(no.0, "internal");
    let state = all.state(&NOW, of(there)).unwrap().state;
    assert_eq!(state, NodeState::CONNECTED);
    drop(far);
    town.rest([1, 0]);
}
