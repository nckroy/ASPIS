// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A bind (ADR 0072; docs/design/call-language.md, "Binding"): the session it
//! gives, the grant that it leaves alone, and what becomes of a session that
//! won't do.

#[path = "common/desk.rs"]
mod desk;
#[path = "common/plain.rs"]
mod plain;

use aspis_call::{
    accounts::Kind,
    extension::Extensions,
    header::{Info, RequestHead, RequestId},
    spill::SpillRef,
    testing::net::Got,
};
use aspis_interfaces::aspis::bind::{
    grants::v1::{self as grants, methods as minting},
    v1::{self as binding, methods::bind},
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Kernel, NotBound, Session, Until, Want,
    testing::{Fault, Op, Thread},
};
use desk::{COUNTER, Client, Desk, Loop, PEEK, RUN, ask, call};
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{CallOptions, CapOps, Channel, Deadline},
    error::Outcome,
    view::{Seq, Str, Unknown},
    wire::{EncodeCx, Writer},
};
use plain::{CLOSE, Plain, SESSION};

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};
const BIND: u16 = bind::NUMBER;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// A grant of the desk's, minted as a spawner does, that allows all of the
/// counter or only these groups. It is in a slot of the client's.
fn grant(desk: &Desk, client: &mut Client, groups: Option<&[Str<'_>]>) -> CSlot {
    let k = client.k.clone();
    let minter = client.process.space.alloc().unwrap();
    {
        let mut server = desk.server.borrow_mut();
        let (core, port) = server.split();
        let made = core.issue_minter(port).unwrap();
        let from = (&desk.k, made.cap);
        desk.node.give(from, (&k, minter), Rights(15), 0);
        desk.process.space.discard(&desk.k, made.cap);
    }
    let mut to = grants::Client {
        channel: client.open(minter),
    };
    let req = minting::mint::Request {
        number: 1,
        object: None,
        role: None,
        label: "client".into(),
        remote: false,
        unknown_: u(),
    };
    let mut got = to.mint(&NOW, req).unwrap();
    let cap = got.caps.take(got.reply.grant).unwrap();
    let req = minting::allow::Request {
        number: 1,
        allows: grants::types::Allowed {
            interface: COUNTER.id,
            major: 1,
            groups: groups.map(Seq::Slice),
            unknown_: u(),
        },
        unknown_: u(),
    };
    to.allow(&NOW, req).unwrap();
    let kept = client.process.fix(9);
    k.move_to(cap, kept).unwrap();
    client.process.space.free(cap);
    kept
}

fn methods(k: &Thread) -> Vec<u16> {
    let of = |op| match op {
        Op::Call(s) => Some(s.method()),
        _ => None,
    };
    k.take_ops().into_iter().filter_map(of).collect()
}

#[test]
fn a_bind_gives_a_session_and_leaves_the_grant() {
    let node = aspis_session::testing::Node::new();
    let desk = Desk::new(&node, Loop::Turn);
    let mut client = Client::new(&node, 0);
    let grant = grant(&desk, &mut client, None);
    let caller = desk::caller(&client.k, client.process.space, desk::PREFIXES[1]);
    client.k.take_ops();
    let mut b = Binder::new(&caller, grant);
    let want = Want::all(&COUNTER, "client");
    let mut one = b.bind(&want, Until::At(5_000)).unwrap();
    let groups = ["all".into()];
    let some = Want {
        groups: Some(&groups),
        ..want
    };
    let mut two = b.bind(&some, Until::At(5_000)).unwrap();
    assert_eq!(one.session_minor(), 0);
    for (n, s) in [&mut one, &mut two].into_iter().enumerate() {
        let got = call(s, RUN, &NOW, ask(0), &[]).unwrap();
        assert_eq!(got.run as usize, n + 1);
    }
    // Each is its own session, which its drop closes.
    drop(one);
    call(&mut two, PEEK, &NOW, ask(0), &[]).unwrap();
    drop((two, b));
    let m = methods(&client.k);
    assert_eq!(m, [BIND, BIND, RUN, RUN, CLOSE, PEEK, CLOSE]);
    // The grant is as good as before.
    let mut b = Binder::new(&caller, grant);
    drop(b.bind(&want, Until::Never).unwrap());
    drop(b);
    client.check();
}

/// A session for requests longer than a message. The bind itself is never
/// long: one that spilled is refused before its memory is looked at.
#[test]
fn a_bind_says_how_long_requests_may_be() {
    let node = aspis_session::testing::Node::new();
    let desk = Desk::wide(&node, Loop::Turn, desk::SHARES);
    let mut client = Client::new(&node, 0);
    let grant = grant(&desk, &mut client, None);
    let caller = desk::caller(&client.k, client.process.space, desk::PREFIXES[1]);
    let mut b = Binder::new(&caller, grant);
    let want = Want::all(&COUNTER, "client");
    let body = desk::octets(1, desk::LONG_MAX);
    // The short one has no room for the body, whatever memory it has.
    let mut short = b.bind(&want, Until::Never).unwrap();
    short.set_long(Some(client.long(30)));
    let e = desk::long(&mut short, desk::VIEW, &NOW, &body).unwrap_err();
    e.is("too_large", Outcome::Refused);
    let mut wide = b
        .bind_with::<{ desk::LONG_MAX }>(&want, Until::Never)
        .unwrap();
    wide.set_long(short.set_long(None));
    let got = desk::long(&mut wide, desk::VIEW, &NOW, &body).unwrap();
    assert_eq!(got, desk::mixed(&body));

    let id = RequestId([7; 16]);
    let head = RequestHead {
        info: Info::NONE,
        method: BIND,
        deadline: 0,
        id,
        extensions: Extensions::NONE,
    };
    let at = SpillRef {
        offset: 0,
        length: 100,
    };
    let mut buf = [0; 64];
    let mut w = Writer::new(&mut buf);
    head.encode(&mut w, Some(&at)).unwrap();
    let n = w.len();
    let k = &client.k;
    let receive = [101, 102, 103].map(|i| k.slot(i));
    let caps = [Some(client.memory), None, None];
    let got = k.call(grant, &buf[..n], &caps, &receive, None).unwrap();
    let got = Got::read(got.data.as_slice(), Vec::new(), None);
    assert_eq!(got.no(), ("malformed", Outcome::Refused));
    assert_eq!(desk.copies().refused, 0);
    drop((short, wide, b));
    client.check();
}

#[test]
fn a_refused_bind_says_why() {
    let node = aspis_session::testing::Node::new();
    let desk = Desk::new(&node, Loop::Turn);
    let mut client = Client::new(&node, 0);
    let none: [Str<'_>; 0] = [];
    let grant = grant(&desk, &mut client, Some(&none));
    let caller = desk::caller(&client.k, client.process.space, desk::PREFIXES[1]);
    let mut b = Binder::new(&caller, grant);
    let want = Want::all(&COUNTER, "client");
    let mut refused = |want: &Want<'_>, name: &str, sent: usize| {
        client.k.take_ops();
        match b.bind(want, Until::At(5_000)) {
            Err(NotBound::Call(e)) => {
                assert_eq!(e.rpc().and_then(|e| e.name()), Some(name));
                assert_eq!(e.outcome, Outcome::Refused);
            }
            other => panic!("{:?}", other.map(|_| ())),
        }
        assert_eq!(methods(&client.k), vec![BIND; sent]);
    };
    let major = idl_rt::meta::InterfaceMeta {
        major: 2,
        ..COUNTER
    };
    let other = idl_rt::meta::InterfaceMeta {
        id: [7; 32],
        ..COUNTER
    };
    refused(&Want::all(&major, "client"), "version_unsupported", 1);
    refused(&Want::all(&other, "client"), "no_such_object", 1);
    refused(
        &Want {
            minimum_minor: 1,
            ..want
        },
        "version_unsupported",
        1,
    );
    // More groups than a bind may name are refused here.
    let nine: [Str<'_>; 9] = std::array::from_fn(|_| "all".into());
    let many = Want {
        groups: Some(&nine),
        ..want
    };
    refused(&many, "malformed", 0);
    drop(b);
    client.check();
}

/// A server that answers a bind with a session that has these rights, and
/// says that it speaks this minor.
fn gives(rights: Rights, minor: u16) -> (Plain, CSlot) {
    let mut badge = 100;
    let p = Plain::new(Box::new(move |r, k, w| {
        assert_eq!(r.head.method, BIND);
        badge += 1;
        let [kept, out] = [10 + badge - 100, 60].map(|i| k.slot(i));
        k.mint(k.slot(1), kept, badge).unwrap();
        k.copy(kept, out, rights).unwrap();
        let rep = bind::Reply {
            session: CapArg::Move(out),
            minor,
            unknown_: u(),
        };
        let mut sink = idl_rt::cap::Positions::new();
        rep.encode(w, &EncodeCx::ANY, &mut sink).unwrap();
        [Some(out), None, None]
    }));
    let grant = p.give(9, 7);
    (p, grant)
}

/// The counter, as a client of minor 3 knows it.
const NEWER: idl_rt::meta::InterfaceMeta = idl_rt::meta::InterfaceMeta {
    minor: 3,
    ..COUNTER
};

#[test]
fn the_minor_is_the_lower_of_the_two() {
    for (server, spoken) in [(1, 1), (3, 3), (9, 3)] {
        let (p, grant) = gives(SESSION, server);
        let mut b = Binder::new(&p.caller(), grant);
        let want = Want {
            minimum_minor: 1,
            ..Want::all(&NEWER, "client")
        };
        let s = b.bind(&want, Until::At(5_000)).unwrap();
        assert_eq!(s.session_minor(), spoken);
        assert_eq!(*p.closed.borrow(), []);
        drop((s, b));
        assert_eq!(*p.closed.borrow(), [101]);
        p.check(&[grant]);
    }
}

#[test]
fn a_session_that_wont_do_is_closed() {
    for (rights, minor, missing, below) in [
        // Below the minimum, whatever its rights.
        (SESSION, 1, Rights::NONE, Some(1)),
        // It lacks the right to pass a capability.
        (
            Rights::WRITE.union(Rights::GRANT_REPLY),
            2,
            Rights::GRANT,
            None,
        ),
    ] {
        let (p, grant) = gives(rights, minor);
        let mut b = Binder::new(&p.caller(), grant);
        let want = Want {
            minimum_minor: 2,
            ..Want::all(&NEWER, "client")
        };
        let e = b.bind(&want, Until::At(5_000)).err().unwrap();
        let short = NotBound::Short {
            missing,
            below_minimum: below,
        };
        assert_eq!(e, short);
        // Its one badge was closed, and the grant's not.
        assert_eq!(*p.closed.borrow(), [101]);
        assert_eq!(p.called(), [BIND, CLOSE]);
        drop(b);
        assert_eq!(p.called(), []);
        p.check(&[grant]);
    }
}

/// A server that has died costs a caller its limit, or that of the request
/// which it serves itself.
#[test]
fn a_bind_ends_at_its_limit() {
    let (p, grant) = gives(SESSION, 3);
    p.stop();
    let mut b = Binder::new(&p.caller(), grant);
    let want = Want::all(&NEWER, "client");
    let mut late = |until, limit| {
        let Err(NotBound::Call(e)) = b.bind(&want, until) else {
            panic!("it is bound");
        };
        assert_eq!(e.rpc().and_then(|e| e.name()), Some("deadline_passed"));
        assert_eq!(p.node.now(), limit);
    };
    late(Until::At(1_100), 1_100);
    let served = p.client.serve(Some(1_300));
    late(Until::At(1_200), 1_200);
    late(Until::Never, 1_300);
    drop(served);
    drop(b);
    p.check(&[grant]);
}

/// Whatever fails in a bind, no slot is lost, and no session is left that
/// anybody could still close.
#[test]
fn a_failure_anywhere_in_a_bind_leaves_no_slot() {
    let run = |minor, fault: Option<(usize, Fault)>| {
        let (p, grant) = gives(SESSION, minor);
        p.client.take_ops();
        if let Some((n, f)) = fault {
            p.client.fault_at(n, f);
        }
        let mut b = Binder::new(&p.caller(), grant);
        let want = Want {
            minimum_minor: 2,
            ..Want::all(&NEWER, "client")
        };
        let s: Option<Session<'_, Thread>> = b.bind(&want, Until::At(5_000)).ok();
        drop((s, b));
        p.check(&[grant]);
        p.client.take_ops()
    };
    let mut tried = 0;
    for minor in [1, 2] {
        for (n, op) in run(minor, None).iter().enumerate() {
            let faults = match op {
                // One that fails loses its slot (tests/space.rs).
                Op::Delete(_) => continue,
                Op::Call(_) => &Fault::ALL[..],
                _ => &[Fault::Refuse],
            };
            for f in faults {
                println!("minor {minor}, operation {n}, {op:?}: {f:?}");
                run(minor, Some((n, *f)));
                tried += 1;
            }
        }
    }
    assert!(tried > 30, "{tried}");
}

/// The request holds what the caller asked for.
#[test]
fn a_bind_sends_what_it_wants() {
    let (p, grant) = gives(SESSION, 3);
    let mut b = Binder::new(&p.caller(), grant);
    let groups = ["read".into(), "write".into()];
    let want = Want {
        object: Some([9; 32]),
        interface: &NEWER,
        minimum_minor: 2,
        groups: Some(&groups),
        label: "a client",
    };
    p.client.take_ops();
    drop(b.bind(&want, Until::At(4_000)).unwrap());
    let ops = p.client.take_ops();
    let Some(Op::Call(sent)) = ops.first() else {
        panic!("{ops:?}")
    };
    let mut octets = [0; 960];
    let mut w = Writer::new(&mut octets);
    let req = bind::Request {
        object: Some([9; 32]),
        interface: COUNTER.id,
        major: 1,
        minimum_minor: 2,
        groups: Some(Seq::Slice(&groups)),
        credentials: None,
        label: "a client".into(),
        unknown_: u(),
    };
    req.encode(&mut w, &EncodeCx::ANY).unwrap();
    let n = w.len();
    assert!(sent.octets.ends_with(&octets[..n]));
    assert_eq!(sent.deadline, Some(4_000));
}

/// A grant of a server that is slow for a while, in the hands of a client.
fn slow() -> (Desk, Client, CSlot) {
    let node = aspis_session::testing::Node::new();
    let desk = Desk::new(&node, Loop::Turn);
    let mut client = Client::new(&node, 0);
    let grant = grant(&desk, &mut client, None);
    (desk, client, grant)
}

const MOST: usize = desk::LIMITS.badges.max as usize;

/// The server hears of none of these closes in time, and the client loses more
/// sessions than a grant may have. It still gets each new one, and a drop
/// waits no longer than before.
#[test]
fn a_session_that_a_slow_server_didnt_close_is_closed_later() {
    let (desk, client, grant) = slow();
    let (node, space) = (&desk.node, client.process.space);
    let caller = desk::caller(&client.k, space, desk::PREFIXES[1]);
    let mut b = Binder::new(&caller, grant);
    let want = Want::all(&COUNTER, "client");
    for round in 0..3 * MOST {
        let s = b.bind(&want, Until::At(node.now() + 5_000));
        let s = s.unwrap_or_else(|e| panic!("round {round}: {e:?}"));
        desk.stop();
        let from = node.now();
        drop(s);
        assert_eq!(node.now(), from + 1_000);
        assert_eq!(space.unclosed(), round % MOST + 1);
        desk.serve(Loop::Turn);
    }
    client.check();
}

/// A session that a handle still has is never ended to make room, and the
/// refusal is the server's own.
#[test]
fn a_bind_that_finds_no_room_ends_no_session_in_use() {
    let (desk, client, grant) = slow();
    let (node, space) = (&desk.node, client.process.space);
    let caller = desk::caller(&client.k, space, desk::PREFIXES[1]);
    let mut b = Binder::new(&caller, grant);
    let want = Want::all(&COUNTER, "client");
    let mut held: Vec<_> = (0..MOST - 1)
        .map(|_| b.bind(&want, Until::Never).unwrap())
        .collect();
    let refused = |b: &mut Binder<'_, _>, until| match b.bind(&want, until) {
        Err(NotBound::Call(e)) => assert_eq!(e.outcome, Outcome::Refused),
        _ => panic!("it isn't refused"),
    };
    let lost = b.bind(&want, Until::Never).unwrap();
    client.k.fault([Fault::TimeOutBefore]);
    drop(lost);
    assert_eq!(space.unclosed(), 1);
    // It makes room for one, and then there is none to make.
    client.k.take_ops();
    held.push(b.bind(&want, Until::Never).unwrap());
    assert_eq!(methods(&client.k), [BIND, CLOSE, BIND]);
    refused(&mut b, Until::Never);
    assert_eq!(methods(&client.k), [BIND]);
    for s in &mut held {
        call(s, PEEK, &NOW, ask(0), &[]).unwrap();
    }
    // A close that fails again is kept for the next bind. The time for it is
    // no longer than the bind's.
    client.k.fault([Fault::TimeOutBefore]);
    drop(held.pop());
    client.k.take_ops();
    client.k.fault([None, Some(Fault::TimeOutBefore)]);
    let until = node.now() + 400;
    refused(&mut b, Until::At(until));
    let ends = client.k.take_ops().into_iter().filter_map(|op| match op {
        Op::Call(s) => Some(s.deadline),
        _ => None,
    });
    assert_eq!(ends.collect::<Vec<_>>(), [Some(until); 2]);
    assert_eq!(space.unclosed(), 1);
    drop(b.bind(&want, Until::Never).unwrap());
    drop(held);
    client.check();
    assert_eq!(client.k.full().len(), 2, "the grant and the memory");
}

/// A session that was kept is given up when the runtime has no other slot.
#[test]
fn a_kept_session_costs_no_call_its_slots() {
    let (_desk, client, grant) = slow();
    let space = client.process.space;
    let caller = desk::caller(&client.k, space, desk::PREFIXES[1]);
    let mut b = Binder::new(&caller, grant);
    let want = Want::all(&COUNTER, "client");
    let mut s = b.bind(&want, Until::Never).unwrap();
    for _ in 0..3 {
        let other = b.bind(&want, Until::Never).unwrap();
        client.k.fault([Fault::TimeOutBefore]);
        drop(other);
    }
    // An answer nobody took has three slots, and no other is free.
    call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
    let all: Vec<_> = std::iter::from_fn(|| space.alloc()).collect();
    let three = space.available();
    assert_eq!((three, space.unclosed()), (3, 3));
    let cap = *s.cap();
    let other = s.dup(&cap, Deadline::Inherit).unwrap();
    call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
    assert!(space.unclosed() < 3);
    client.delete(other);
    all.into_iter().for_each(|c| space.free(c));
    drop(s);
    client.check();
}

/// Nor does a server that opens sessions for callers that have stopped waiting
/// lock them out: a session that nobody got ends once nobody can ask for it
/// again, a second after the bind's deadline.
#[test]
fn a_session_that_nobody_got_ends_once_nobody_can_ask_for_it() {
    let (desk, client, grant) = slow();
    let node = &desk.node;
    let caller = desk::caller(&client.k, client.process.space, desk::PREFIXES[1]);
    let mut b = Binder::new(&caller, grant);
    let want = Want::all(&COUNTER, "client");
    let badges = |desk: &Desk| {
        let mut server = desk.server.borrow_mut();
        let r = server.split().0.registry();
        let payer = r.payer_of(r.grant_of(1).unwrap());
        r.accounts.held(payer, Kind::Badge)
    };
    for _ in 0..3 * MOST {
        client.k.fault([Fault::TimeOutAfter]);
        let until = Until::At(node.now() + 500);
        assert!(b.bind(&want, until).is_err());
        assert_eq!(badges(&desk), 1);
        node.pass(1_600);
    }
    // Until then a retry gets it, and it stays.
    client.k.fault([Fault::CancelAfter]);
    let end = node.now() + 500;
    let Err(NotBound::Call(e)) = b.bind(&want, Until::At(end)) else {
        panic!("it was canceled");
    };
    let again = CallOptions::again(e.sent.unwrap());
    let mut c = binding::Client {
        channel: Session::<'_, Thread>::borrowed(&caller, grant, 0),
    };
    let req = bind::Request {
        object: None,
        interface: COUNTER.id,
        major: 1,
        minimum_minor: 0,
        groups: None,
        credentials: None,
        label: "client".into(),
        unknown_: u(),
    };
    let mut got = c.bind(&again, req).unwrap();
    let (session, minor) = (got.reply.session, got.reply.minor);
    let (cap, _) = got.caps.take_bound(session, &COUNTER, 0, minor).unwrap();
    node.pass(5_000);
    let mut s = client.open(cap);
    for _ in 0..2 {
        call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
    }
    drop((s, b, c));
    assert_eq!(badges(&desk), 0);
    client.check();
}
