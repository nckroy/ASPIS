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

use aspis_interfaces::aspis::rpc::peers::v1::{
    self as peers, errors, methods,
    types::{self, NodeState},
};
use aspis_object_id::{ObjectId, well_known};
use aspis_rpc::calls::Held;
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
    view::{Array, Seq, Unknown},
};
use nodes::BAD;
use site::{Joiner, Town};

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

/// The worker writes a long answer into the memory of the last long request,
/// which the manager that got it could read. It can't any more by then.
#[test]
fn an_answer_that_an_earlier_manager_cannot_read() {
    let (town, _client, _, mut far) = bound();
    let revokes = || {
        let ops = town.sides[B].engine_thread().take_ops();
        ops.iter().filter(|o| matches!(o, Op::Revoke(_))).count()
    };
    revokes();
    let body = desk::octets(1, 5_000);
    long(&mut far, VIEW, &within(&town, 5_000), &body).unwrap();
    assert_eq!(revokes(), 0, "nobody had it before");
    for n in [1, 0] {
        let ask = 9_000_u32.to_be_bytes();
        long(&mut far, SHOW, &within(&town, 5_000), &ask).unwrap();
        assert_eq!(revokes(), n);
    }
    // And what it answered isn't behind the next request.
    let body = desk::octets(2, 1_000);
    long(&mut far, VIEW, &within(&town, 5_000), &body).unwrap();
    let sent = town.sides[B].sent(0);
    let len = sent.iter().rposition(|b| *b != 0).unwrap() + 1;
    assert!((1_000..1_100).contains(&len), "{len}");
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

/// A restore from a snapshot: no octet goes out under the old keys, what
/// was under way ends, and what comes next is new.
#[test]
fn an_engine_that_forgets() {
    let (town, mut client, grant, mut far) = bound();
    call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap();
    town.run_for(5_000);
    let (before, numbers) = (town.net.sent.get(), town.sides[A].held());
    assert_eq!(numbers.imports, 1);
    town.sides[A].forget();
    assert_eq!(town.sides[A].held().imports, 0);
    town.run_for(100);
    assert_eq!(town.net.sent.get(), before, "a word of the old connection");
    let no = call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap_err();
    no.is("session_ended", Outcome::Unreachable);
    drop(far);
    // The bind capability is the client's as before.
    let mut far = bind(&town, &mut client, grant).unwrap();
    call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap();
    // While a call is under way, nobody knows what became of it.
    town.net.cut.set(true);
    let (start, side) = (town.node.now(), town.sides[A].clone());
    town.node.at(start + 500, move || side.forget());
    let no = call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap_err();
    assert_eq!(no.outcome, Outcome::Indeterminate);
    assert_eq!(town.node.now(), start + 500);
    town.net.cut.set(false);
    drop(far);
    // The other node gives up what it had by itself.
    town.run_for(60_000);
    assert!(!town.has_session(B));
    let held = [A, B].map(|side| town.sides[side].held());
    let bind = Held {
        binds: 1,
        ..Held::default()
    };
    assert_eq!(held, [bind, Held::default()]);
    let slots = [A, B].map(|side| town.sides[side].slots());
    assert_eq!((slots, town.node.lost()), ([1, 0], 0));
}

/// The octets run out just when the engine needs a number for a session: it
/// finishes the turn all the same, and forgets everything after it. First
/// that is the answer to another node's bind, then a session that a client
/// passes.
#[test]
fn an_engine_whose_random_octets_run_out_in_a_turn() {
    // The other node's engine.
    let (town, mut client, grant, far) = bound();
    town.sides[B].runs_dry();
    let no = bind(&town, &mut client, grant).err().unwrap();
    assert_eq!(no.1, Outcome::Indeterminate, "{}", no.0);
    assert!(!town.sides[B].is_dry());
    drop(far);
    town.run_for(60_000);
    assert!(!town.has_session(B), "its engine forgot both");
    let mut far = bind(&town, &mut client, grant).unwrap();
    call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap();

    // And the client's own.
    let own = client.cap(&town.managers[A], 0);
    town.sides[A].runs_dry();
    let args = [(Is::Own, CapArg::Move(own))];
    let no = call(&mut far, TAKE, &within(&town, 5_000), ask(0), &args).unwrap_err();
    assert_eq!(no.outcome, Outcome::Indeterminate, "{no:?}");
    assert!(!town.sides[A].is_dry());
    assert_eq!(town.sides[A].held().exports, 0);
    drop(far);
    let mut far = bind(&town, &mut client, grant).unwrap();
    call(&mut far, RUN, &within(&town, 5_000), ask(0), &[]).unwrap();
    drop(far);
    town.run_for(60_000);
    assert_eq!(town.managers[B].shop.borrow().most(), 1, "one ran twice");
    // Not [`Town::rest`]: two workers were at work at once, and one that has
    // nothing more to do frees its last slot with its next job.
    let held = [A, B].map(|side| town.sides[side].held());
    let bind = Held {
        binds: 1,
        ..Held::default()
    };
    assert_eq!(held, [bind, Held::default()]);
    let slots = [A, B].map(|side| town.sides[side].slots());
    assert_eq!((slots, town.node.lost()), ([1, 0], 0));
}

/// The main thread hears of no session's end, so it looks.
#[test]
fn clients_that_have_no_session_left() {
    let town = Town::new();
    let mut client = Client::new(&town.node, 0);
    let side = &town.sides[A];
    let mut peers = side.peers(&mut client, 1, None);
    let mut node = |town: &Town| {
        let node = town.id(B).octets();
        let unknown_ = u();
        let req = methods::node::Request { node, unknown_ };
        let mut got = peers.node(&NOW, req).unwrap();
        got.caps.take(got.reply.bind).unwrap()
    };
    let grant = node(&town);
    assert!(side.drop_ended());
    assert_eq!(side.held().binds, 1, "it has a session");
    client.process.space.discard(&client.k, grant);
    drop(node);
    drop(peers);
    // The engine doesn't answer: it is asked again.
    side.main.fault([Fault::TimeOutBefore]);
    assert!(!side.drop_ended());
    assert_eq!(side.held().binds, 1);
    assert!(side.drop_ended());
    assert_eq!(side.held().binds, 0);
    side.main.fault([Fault::TimeOutBefore]);
    assert!(side.drop_ended(), "there is nothing left to ask");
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

/// What other nodes passed to a manager goes back once it has ended.
#[test]
fn what_a_manager_had_when_it_ended() {
    let (town, client, _, mut far) = bound();
    let own = client.cap(&town.managers[A], 0);
    town.managers[B].shop.borrow_mut().keeps = true;
    let args = [(Is::Own, CapArg::Move(own))];
    call(&mut far, TAKE, &within(&town, 5_000), ask(0), &args).unwrap();
    assert_eq!(town.sides[B].held().imports, 1);
    assert!(town.sides[B].service.borrow().manager_ended(1), "another");
    assert_eq!(town.sides[B].held().imports, 1);
    assert!(town.sides[B].service.borrow().manager_ended(0));
    town.run_for(5_000);
    assert_eq!(town.sides[B].held().imports, 0);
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

// ---- A node's first call -----------------------------------------------------------

/// A client of the node B makes one at A, which is the realm's CA.
#[test]
fn a_first_call_through_the_service() {
    let town = Town::new();
    let mut client = Client::new(&town.node, 0);
    let mut peers = town.sides[B].first_calls(&mut client, 60);
    let ip = ip_of(A);
    let chain = |peers: &mut peers::Client<Joiner>, port| {
        let ip = Array(Seq::from(&ip[..]));
        let to = types::Address { ip, port };
        let req = methods::first_chain::Request { to, unknown_: u() };
        let r = peers.first_chain(&within(&town, 1_000), req);
        r.map(|r| [r.server, r.ca, r.root].map(|c| c.to_vec()))
            .map_err(|e| what(&e))
    };
    let call = |peers: &mut peers::Client<Joiner>, request: &[u8]| {
        let req = methods::first_call::Request {
            request: request.into(),
            unknown_: u(),
        };
        let r = peers.first_call(&within(&town, 1_000), req);
        r.map(|r| (r.failed, r.answer.to_vec()))
            .map_err(|e| what(&e))
    };
    // Something that has changed says when to ask again.
    let wait = |ask: &mut dyn FnMut() -> bool| {
        for _ in 0..100 {
            if ask() {
                return;
            }
            town.run_for(20);
        }
        panic!("nothing comes");
    };
    assert_eq!(call(&mut peers, &[0; 4]), Err("no_connection"));
    let port = aspis_rpc::peers::limits::PORT;
    let mut shown = Err("");
    wait(&mut || {
        shown = chain(&mut peers, port);
        shown != Err("not_yet")
    });
    let golden = ["node.cer", "rpc-ca.cer", "root.cer"].map(|n| nodes::golden(n).to_vec());
    assert_eq!(shown.unwrap(), golden);

    // The method that stands for `enroll` counts its runs.
    let ask = [desk::how::REPLY, 0, 0, 0, 0, 0];
    let mut got = Err("");
    wait(&mut || {
        got = call(&mut peers, &ask);
        got != Err("not_yet")
    });
    let (failed, answer) = got.clone().unwrap();
    assert!(!failed && !answer.is_empty(), "{answer:?}");
    assert_eq!(town.office.shop.borrow().total, 1);
    // The answer stays, whatever is asked. The two buffers that lend it are
    // on loan for a moment, and the eventcount says when one is back.
    let changed = town.sides[B].changed();
    assert_eq!(call(&mut peers, &[]), Err("not_yet"));
    wait(&mut || call(&mut peers, &[]) == got);
    assert!(town.sides[B].changed() > changed);
    assert_eq!(town.office.shop.borrow().total, 1);

    // The longest request there is goes all the way, and is wrong there.
    town.run_for(3_000);
    wait(&mut || chain(&mut peers, port).is_ok());
    let long = vec![0; 32_768];
    wait(&mut || {
        got = call(&mut peers, &long);
        got != Err("not_yet")
    });
    assert!(got.unwrap().0);

    // Nobody is at another port.
    town.run_for(3_000);
    let mut no = Err("");
    wait(&mut || {
        no = chain(&mut peers, port + 1);
        no != Err("not_yet") || {
            town.run_for(1_000);
            false
        }
    });
    assert_eq!(no, Err("no_answer"));

    // The client ends in the middle, and all of it goes.
    assert_eq!(chain(&mut peers, port), Err("not_yet"));
    assert_eq!(town.sides[B].held().first, [0, 1]);
    drop(peers);
    town.sides[B].client_ends();
    assert_eq!(town.sides[B].held().first, [0, 0]);
    town.run_for(30_000);
    town.rest([0, 0]);
}

/// A session that is about one node makes no first call.
#[test]
fn a_first_call_is_about_no_node() {
    let town = Town::new();
    let mut client = Client::new(&town.node, 0);
    let mut peers = town.sides[B].peers(&mut client, 1, Some(town.id(A).octets()));
    let ip = ip_of(A);
    let ip = Array(Seq::from(&ip[..]));
    let to = types::Address { ip, port: 1 };
    let req = methods::first_chain::Request { to, unknown_: u() };
    let no = peers.first_chain(&within(&town, 1_000), req).unwrap_err();
    assert_eq!(what(&no), "no_such_object");
}

fn what(e: &CallError<'_, errors::Error<'_>>) -> &'static str {
    let own = e.app().and_then(|e| e.name());
    own.or(e.rpc().and_then(|e| e.name())).unwrap_or("its own")
}

fn ip_of(side: usize) -> [u8; 16] {
    nodes::location(nodes::address(side as u16)).ip().octets()
}
