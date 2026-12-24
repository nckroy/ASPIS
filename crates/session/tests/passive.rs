// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A passive server's loop (ADR 0051, rule 3; ADR 0054, rule 2;
//! `specs/PassiveGuardian.tla`): when it doesn't start, that it answers with
//! `reply_recv` alone, which answers it forgets, that it goes on to a plain
//! receive when an answer had no caller, what it does with an answer's
//! capabilities, and that it calls no other server.
//!
//! The fake kernel plays a guardian that never fails: it counts a rescue as
//! soon as the caller of a request leaves. `tests/guardian.rs` has the real
//! one, and the test root program both on a real kernel.

#[path = "common/desk.rs"]
mod desk;

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use aspis_call::{
    client::Stopped,
    header::{Message, RequestId},
    limits::Served,
    testing::net::request,
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Kernel, NotServing, Parts, Stop, Turn, Until, Want,
    guardian::STARTED,
    server::LongNeeds,
    space::UNCLOSED,
    testing::{Fault, MEMORY, Node, Op, Thread},
};
use desk::{
    COUNTER, Client, Desk, GIVE, LEND, LIMITS, Loop, NOTE, OPEN, PEEK, Process, RUN, SERVED,
    SERVED_CALLS, SHARES, WATCH, ask, badges, body, call, how, long_parts, meta, parts,
    start_passive,
};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, CapOps, Deadline},
    error::Outcome,
    meta::{BodyMeta, InterfaceMeta, MethodMeta, StreamKind, StreamMeta},
};

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

fn id(n: u8) -> RequestId {
    RequestId([n; 16])
}

/// A passive server and a client.
fn world() -> (Node, Desk, Client) {
    let node = Node::new();
    let desk = Desk::new(&node, Loop::Passive);
    let client = Client::new(&node, 0);
    desk.did();
    (node, desk, client)
}

/// The octets as `Kernel::call` takes them, on a raw session. The answer and
/// how many capabilities it brought, which are in slots 101 and on.
fn raw(c: &Client, on: CSlot, octets: &[u8]) -> Result<(Vec<u8>, u8), Stopped> {
    let k = &c.k;
    let receive = [101, 102, 103].map(|i| k.slot(i));
    let limit = Some(k.now() + 5_000);
    let d = k.call(on, octets, &[None; 3], &receive, limit)?;
    Ok((d.data.as_slice().to_vec(), d.transferred))
}

fn is_reply(octets: &[u8]) -> bool {
    use aspis_call::header::Answer;
    matches!(Message::decode(octets), Ok(Message::Response(r))
        if matches!(r.head.answer, Answer::Reply { .. }))
}

fn ask_for(method: u16, number: u8) -> Vec<u8> {
    request(method, id(number), 0, &body(ask(0), &[]))
}

// ---- The checks at start ----------------------------------------------------

struct Start {
    process: Process,
    endpoint: CSlot,
    reply: CSlot,
    rescues: &'static AtomicU64,
}

impl Start {
    fn new() -> Start {
        let mut process = Process::new(&Node::new());
        let [endpoint, reply] = [1, 2].map(|i| process.fix(i));
        process.k.endpoint(endpoint);
        process.k.reply_object(reply);
        Start {
            process,
            endpoint,
            reply,
            rescues: Box::leak(Box::default()),
        }
    }

    fn marked() -> Start {
        let s = Start::new();
        s.process.k.mark(s.endpoint, s.rescues);
        s
    }

    fn parts(&self) -> Parts<'static, 'static, Thread> {
        Parts {
            served: &SERVED_CALLS,
            ..parts(self.endpoint, self.reply)
        }
    }

    /// It doesn't start, took nothing, told nobody, and left no slot behind.
    fn refused(&self, p: Parts<'static, '_, Thread>) -> NotServing {
        let before = self.process.k.full();
        let free = self.process.space.available();
        self.process.k.take_ops();
        let started = self.process.k.slot(6);
        let r = start_passive(p, &self.process, started);
        let Err(e) = r else {
            panic!("it started");
        };
        let ops = self.process.k.take_ops();
        let asks = |op: &Op| matches!(op, Op::Identify(_) | Op::CallsOnly(_));
        assert!(ops.iter().all(asks), "{ops:?}");
        assert_eq!(self.process.k.full(), before);
        assert_eq!(self.process.space.available(), free);
        e
    }

    /// The same, for a server of one method.
    fn refused_method(&self, m: MethodMeta) -> NotServing {
        let methods: &'static [MethodMeta] = Vec::leak(vec![COUNTER.methods[0], m]);
        let meta: &'static InterfaceMeta =
            Box::leak(Box::new(InterfaceMeta { methods, ..COUNTER }));
        let served: &'static [Served] = Vec::leak(vec![Served {
            meta,
            highest_minor: 0,
        }]);
        let p = Parts {
            served,
            ..self.parts()
        };
        self.refused(p)
    }
}

#[test]
fn it_starts_only_on_a_marked_endpoint() {
    let mut s = Start::new();
    assert_eq!(s.refused(s.parts()), NotServing::NotCallsOnly);
    // The kernel won't say.
    s.process.k.mark(s.endpoint, s.rescues);
    let asks = |op: &Op| matches!(op, Op::CallsOnly(_));
    s.process.k.before(asks, || Some(Fault::Refuse));
    assert_eq!(s.refused(s.parts()), NotServing::NotCallsOnly);
    // What stops an active server stops a passive one.
    let memory = s.process.fix(3);
    s.process.k.object(memory, MEMORY, Rights(15), true);
    let p = Parts {
        endpoint: memory,
        ..s.parts()
    };
    assert_eq!(s.refused(p), NotServing::Endpoint);
    let p = Parts {
        reply: memory,
        ..s.parts()
    };
    assert_eq!(s.refused(p), NotServing::Reply);

    let started = s.process.k.slot(6);
    let r = start_passive(s.parts(), &s.process, started);
    assert!(r.is_ok(), "{:?}", r.err());
}

#[test]
fn it_starts_with_no_one_way_method() {
    let s = Start::marked();
    let p = Parts {
        served: &SERVED,
        ..s.parts()
    };
    let one_way = |method| NotServing::OneWay {
        interface: COUNTER.name,
        major: 1,
        method,
    };
    assert_eq!(s.refused(p), one_way(NOTE));
    let m = MethodMeta {
        oneway: true,
        reply: None,
        ..meta(9, "tell")
    };
    assert_eq!(s.refused_method(m), one_way(9));
    // One of a minor that isn't served is no reason.
    let methods: &'static [MethodMeta] = Vec::leak(vec![MethodMeta { since: 1, ..m }]);
    let meta: &'static InterfaceMeta = Box::leak(Box::new(InterfaceMeta {
        methods,
        minor: 1,
        ..COUNTER
    }));
    let served = |highest_minor| Parts {
        served: Vec::leak(vec![Served {
            meta,
            highest_minor,
        }]),
        ..s.parts()
    };
    assert_eq!(s.refused(served(1)), one_way(9));
    let r = start_passive(served(0), &s.process, s.process.k.slot(6));
    assert!(r.is_ok(), "{:?}", r.err());
}

#[test]
fn it_starts_with_no_method_longer_than_a_message() {
    let mut s = Start::marked();
    let long = BodyMeta {
        max: 953,
        caps: 0,
        may_spill: true,
    };
    let no_room = |needs| NotServing::NoRoom {
        interface: COUNTER.name,
        major: 1,
        method: 9,
        needs,
    };
    let m = MethodMeta {
        request: long,
        ..meta(9, "put")
    };
    assert_eq!(s.refused_method(m), no_room(LongNeeds::Request(953)));
    let m = MethodMeta {
        readonly: true,
        reply: Some(long),
        ..meta(9, "show")
    };
    assert_eq!(s.refused_method(m), no_room(LongNeeds::Answer(953)));
    let m = MethodMeta {
        readonly: true,
        stream: Some(StreamMeta {
            kind: StreamKind::Lossless,
            item_max: 936,
            entry_max: 949,
        }),
        ..meta(9, "scan")
    };
    assert_eq!(s.refused_method(m), no_room(LongNeeds::Answer(953)));

    // Nor with what long messages need, whether or not a method has any.
    let long = long_parts(&mut s.process, SHARES);
    let p = Parts {
        long: Some(long),
        ..s.parts()
    };
    assert_eq!(s.refused(p), NotServing::LongParts);
}

// ---- The loop ---------------------------------------------------------------

/// It says that it starts once, on its badge, and just before the first
/// receive. From then on it never makes a plain reply, which would leave it
/// without a context, nor a call.
#[test]
fn it_says_that_it_starts_and_then_only_replies_and_receives() {
    let (_, desk, client) = world();
    let cap = client.cap(&desk, 0);
    desk.did();
    assert_eq!(*desk.starts.borrow(), [0; 0]);
    raw(&client, cap, &ask_for(PEEK, 1)).unwrap();
    let ops = desk.did();
    assert_eq!(ops[..2], ["send", "recv"], "{ops:?}");
    assert_eq!(ops.last(), Some(&"reply_recv"), "{ops:?}");
    assert_eq!(*desk.starts.borrow(), [STARTED]);
    for (n, m) in [RUN, PEEK, GIVE, OPEN, LEND, WATCH].into_iter().enumerate() {
        raw(&client, cap, &ask_for(m, n as u8 + 2)).unwrap();
        let ops = desk.did();
        let plain = |op: &&str| matches!(*op, "reply" | "send" | "call");
        assert!(!ops.iter().any(plain), "method {m}: {ops:?}");
        let answers = ops.iter().filter(|op| **op == "reply_recv").count();
        assert_eq!(answers, 1, "method {m}: {ops:?}");
    }
    assert_eq!(*desk.starts.borrow(), [STARTED]);
    assert_eq!(*desk.seen.borrow(), []);
}

/// Without a guardian that hears it, it receives nothing. A cancel isn't
/// that, and it goes on afterwards.
#[test]
fn it_serves_only_once_its_guardian_knows() {
    for (fault, stop) in [
        (Fault::CancelBefore, None),
        (Fault::Gone, Some(Stop::NoGuardian)),
        (Fault::Refuse, Some(Stop::NoGuardian)),
    ] {
        let (_, desk, client) = world();
        let cap = client.cap(&desk, 0);
        desk.did();
        desk.k.fault([fault]);
        let before = raw(&client, cap, &ask_for(RUN, 1));
        assert_eq!(before, Err(Stopped::TimedOutBefore), "{fault:?}");
        let seen: Vec<_> = stop.map(Turn::Stop).into_iter().collect();
        assert_eq!(*desk.seen.borrow(), seen, "{fault:?}");
        assert_eq!(desk.did(), ["send"]);
        assert_eq!(*desk.starts.borrow(), [0; 0]);
        // It tries that again before anything else.
        assert!(is_reply(&raw(&client, cap, &ask_for(RUN, 2)).unwrap().0));
        assert_eq!(*desk.starts.borrow(), [STARTED]);
        assert_eq!(desk.shop.borrow().total, 1);
    }
}

/// Each answer that arrived is forgotten, so a badge never fills its share
/// of the cache.
#[test]
fn forty_cached_calls_in_a_row_on_one_badge() {
    const { assert!(LIMITS.cells_per_badge < 40) };
    let (_, desk, client) = world();
    let mut s = client.session(&desk, 0);
    for n in 1..=40 {
        let got = call(&mut s, RUN, &NOW, ask(n), &[]);
        assert_eq!(got.unwrap().run, n);
        assert_eq!(desk.remembers(), (0, 0), "call {n}");
    }
    assert_eq!(desk.rescues.load(Relaxed), 0);
    drop(s);
    desk.end(0);
    desk.check();
}

/// An answer that nobody got is kept, and the same request gets it.
#[test]
fn an_answer_that_nobody_got_is_kept_for_a_retry() {
    for fault in [Fault::TimeOutAfter, Fault::CancelAfter, Fault::Exit] {
        let (_, desk, client) = world();
        let mut s = client.session(&desk, 0);
        client.k.fault([fault]);
        let soon = CallOptions::new(Deadline::At(client.k.now() + 500));
        let e = call(&mut s, GIVE, &soon, ask(1), &[]);
        let sent = match e {
            // The runtime sent it again by itself.
            Ok(got) => {
                assert_eq!((fault, got.run), (Fault::Exit, 1));
                client.delete(got.caps[0]);
                None
            }
            Err(e) => {
                e.is(e.name, Outcome::Indeterminate);
                assert_eq!(desk.remembers().0, 1, "{fault:?}");
                e.sent
            }
        };
        assert_eq!(desk.rescues.load(Relaxed), 1, "{fault:?}");
        if let Some(sent) = sent.filter(|_| fault != Fault::TimeOutAfter) {
            let got = call(&mut s, GIVE, &CallOptions::again(sent), ask(1), &[]).unwrap();
            assert_eq!((got.run, got.caps.len()), (1, 1));
            client.delete(got.caps[0]);
            assert_eq!(desk.remembers().0, 0, "{fault:?}");
        }
        assert_eq!(desk.shop.borrow().most(), 1, "{fault:?}");
        assert_eq!(*desk.seen.borrow(), []);
        drop(s);
        desk.end(0);
        desk.check();
        client.check();
    }
}

/// Nor is a badge kept that nobody got: a passive server learns of it as it
/// goes on to receive. Those of a dup end with the next message, and a bind's
/// once no retry can ask for it.
#[test]
fn a_badge_that_nobody_got_ends() {
    let (node, desk, mut client) = world();
    let grant = desk::grant_in(&desk, &mut client, None, 9);
    let caller = desk::caller(&client.k, client.process.space, desk::PREFIXES[0]);
    let mut b = Binder::new(&caller, grant);
    let want = Want::all(&COUNTER, "client");
    let mut s = b.bind(&want, Until::Never).unwrap();
    let cap = *s.cap();
    let most = 3 * LIMITS.badges.max;
    for n in 1..=most {
        client.k.fault([Fault::TimeOutAfter]);
        assert!(s.dup(&cap, Deadline::At(node.now() + 500)).is_err());
        assert_eq!(desk.rescues.load(Relaxed), u64::from(n));
        assert_eq!(badges(&desk), 2, "dup {n}");
        call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
        assert_eq!(badges(&desk), 1, "dup {n}");
    }
    for n in 1..=most {
        client.k.fault([Fault::TimeOutAfter]);
        assert!(b.bind(&want, Until::At(node.now() + 500)).is_err());
        assert_eq!(badges(&desk), 2, "bind {n}");
        node.pass(1_600);
        call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
        assert_eq!(badges(&desk), 1, "bind {n}");
    }
    assert_eq!(desk.rescues.load(Relaxed), 2 * u64::from(most));
    drop((s, b));
    assert_eq!(badges(&desk), 0);
    client.check();
}

/// The caller leaves after the kernel delivered its request and before the
/// server's first instruction. Its answer is kept, and nobody else's.
#[test]
fn a_caller_that_leaves_before_the_first_instruction_isnt_forgotten() {
    // Alone, with the first receive.
    let (_, desk, client) = world();
    let cap = client.cap(&desk, 0);
    let first = client.k.post(cap, &ask_for(RUN, 1));
    let k = client.k.clone();
    desk.k.on_arrival(move || k.leave(first));
    raw(&client, cap, &ask_for(PEEK, 2)).unwrap();
    assert_eq!(client.k.ended(first), Some(None));
    assert_eq!(desk.remembers().0, 1);
    raw(&client, cap, &ask_for(RUN, 1)).unwrap();
    assert_eq!(desk.shop.borrow().most(), 1, "it ran again");
    assert_eq!(desk.remembers().0, 0);

    // Behind another whose answer arrives: the reply_recv that answers the
    // one brings the other.
    let (_, desk, client) = world();
    let cap = client.cap(&desk, 0);
    let all = [1, 2, 3].map(|n| client.k.post(cap, &ask_for(RUN, n)));
    let k = client.k.clone();
    desk.k.on_arrival(|| {});
    desk.k.on_arrival(move || k.leave(all[1]));
    raw(&client, cap, &ask_for(PEEK, 9)).unwrap();
    let ended = all.map(|n| client.k.ended(n).unwrap());
    let got = ended.each_ref().map(Option::is_some);
    assert_eq!(got, [true, false, true]);
    assert_eq!(desk.rescues.load(Relaxed), 1);
    assert_eq!(desk.remembers().0, 1);
    let (again, _) = raw(&client, cap, &ask_for(RUN, 2)).unwrap();
    assert!(is_reply(&again));
    let shop = desk.shop.borrow();
    assert_eq!((shop.most(), shop.runs.len()), (1, 4));
    assert_eq!(desk.remembers().0, 0);
}

/// Clients whose calls end as they arrive can't make the server keep
/// another's answers: a badge has few cells, and its next call would be
/// refused.
#[test]
fn callers_that_leave_at_once_cost_others_nothing() {
    let (_, desk, client) = world();
    let two = [client.cap(&desk, 0), client.cap(&desk, 1)];
    let n = 3 * LIMITS.cells_per_badge;
    for n in 1..=n {
        let good = client.k.post(two[0], &ask_for(RUN, n));
        let bad = client.k.post(two[1], &ask_for(PEEK, 100 + n));
        let k = client.k.clone();
        desk.k.on_arrival(|| {});
        desk.k.on_arrival(move || k.leave(bad));
        raw(&client, two[1], &ask_for(PEEK, 200)).unwrap();
        let got = client.k.ended(good).unwrap().unwrap();
        assert!(is_reply(&got), "call {n}");
        assert_eq!(desk.remembers().0, 0, "call {n}");
    }
    assert_eq!(desk.rescues.load(Relaxed), u64::from(n));
}

/// An answer that had no caller receives nothing, so the server receives
/// next, once.
#[test]
fn it_receives_after_an_answer_without_a_caller() {
    let (_, desk, client) = world();
    let cap = client.cap(&desk, 0);
    raw(&client, cap, &ask_for(PEEK, 9)).unwrap();
    desk.did();
    let all = [1, 2].map(|n| client.k.post(cap, &ask_for(PEEK, n)));
    let k = client.k.clone();
    desk.k.on_arrival(move || k.leave(all[0]));
    raw(&client, cap, &ask_for(PEEK, 3)).unwrap();
    let ops = desk.did();
    let waits = |op: &&&str| matches!(**op, "recv" | "reply_recv");
    let waits: Vec<_> = ops.iter().filter(waits).copied().collect();
    let answers = ["recv", "reply_recv", "recv", "reply_recv", "reply_recv"];
    assert_eq!(waits, answers, "{ops:?}");
    assert_eq!(client.k.ended(all[1]).map(|e| e.is_some()), Some(true));
    assert_eq!(*desk.seen.borrow(), []);
}

/// A caller that leaves while the method runs.
#[test]
fn a_caller_that_leaves_in_the_middle_isnt_forgotten() {
    let (node, desk, client) = world();
    let cap = client.cap(&desk, 0);
    desk.shop.borrow_mut().takes = 10;
    let all = [1, 2, 3].map(|n| client.k.post(cap, &ask_for(RUN, n)));
    let k = client.k.clone();
    // In the second one's.
    node.at(node.now() + 15, move || k.leave(all[1]));
    raw(&client, cap, &ask_for(PEEK, 9)).unwrap();
    let got = all.map(|n| client.k.ended(n).unwrap().is_some());
    assert_eq!(got, [true, false, true]);
    assert_eq!(desk.remembers().0, 1);
    raw(&client, cap, &ask_for(RUN, 2)).unwrap();
    assert_eq!(desk.shop.borrow().most(), 1, "it ran again");
    assert_eq!(desk.remembers().0, 0);
}

/// The worker receives the next message on its caller's last bit of budget: the
/// guardian destroys the reply object, which ends the call, before the server
/// has done anything. Returns the message's octets, once it came.
fn cut_next(desk: &Desk) -> Rc<RefCell<Vec<u8>>> {
    let came = Rc::new(RefCell::new(Vec::new()));
    let (k, endpoint, octets) = (desk.k.clone(), desk.endpoint, came.clone());
    desk.stop();
    desk.node.serve(&desk.k, endpoint, move || {
        // Not the server's own, which its next receive names.
        let [held, a, b, c] = [51, 52, 53, 54].map(|i| k.slot(i));
        k.reply_object(held);
        let d = k.recv(endpoint, held, &[a, b, c], None).unwrap();
        *octets.borrow_mut() = d.data.as_slice().to_vec();
        assert!(k.delete(held));
    });
    came
}

/// The client's budget ends in the close that a drop sends, and the client
/// looks at the session's slot before the server, on the spare, has taken the
/// badge back. So it keeps the session, though the server ends it soon after.
/// The slot isn't free then, and it isn't lost: the next one that is kept gives
/// it back, however often this happens.
#[test]
fn a_close_that_the_budget_cuts_costs_no_slot_for_good() {
    let (_, desk, mut client) = world();
    let space = client.process.space;
    let grant = desk::grant_in(&desk, &mut client, None, 9);
    let caller = desk::caller(&client.k, space, desk::PREFIXES[0]);
    let mut b = Binder::new(&caller, grant);
    let mut other = client.session(&desk, 1);
    let free = space.available();
    for round in 1..=3 * UNCLOSED as u64 {
        let s = b
            .bind(&Want::all(&COUNTER, "client"), Until::Never)
            .unwrap();
        let cap = *s.cap();
        let close = cut_next(&desk);
        drop(s);
        assert_eq!(desk.rescues.load(Relaxed), 2 * round - 1);
        assert!(client.k.holds(cap).is_some(), "round {round}");
        assert_eq!((space.unclosed(), space.available()), (1, free - 1));
        assert_eq!(badges(&desk), 1, "round {round}");
        // The server goes on with the request that it has. The fake can't
        // stop a server halfway, so the same request comes once more, for
        // nobody.
        desk.serve(Loop::Passive);
        let late = client.k.post(cap, &close.borrow());
        let k = client.k.clone();
        desk.k.on_arrival(move || k.leave(late));
        call(&mut other, PEEK, &NOW, ask(0), &[]).unwrap();
        assert!(client.k.holds(cap).is_none(), "round {round}");
        assert_eq!(badges(&desk), 0, "round {round}");
        assert_eq!((space.unclosed(), space.available()), (1, free - 1));
    }
    drop((other, b));
    client.check();
}

// ---- Capabilities -----------------------------------------------------------

/// A kept answer and one that isn't, each with a capability: the client has
/// it, and the server's copies are gone once the answer is.
#[test]
fn the_copies_of_an_answers_capabilities_are_deleted() {
    for (method, copies) in [(GIVE, 2), (LEND, 1)] {
        let (_, desk, client) = world();
        let mut s = client.session(&desk, 0);
        for n in 1..=5 {
            desk.k.take_ops();
            let got = call(&mut s, method, &NOW, ask(1), &[]).unwrap();
            assert_eq!((got.run, got.caps.len()), (n, 1));
            let held = client.k.holds(got.caps[0]).unwrap();
            assert_eq!(held.interface, Some(MEMORY));
            client.delete(got.caps[0]);
            let ops = desk.k.take_ops();
            let answer = ops
                .iter()
                .position(|op| matches!(op, Op::ReplyRecv { caps, .. } if caps.len() == 1));
            let (before, after) = ops.split_at(answer.expect("an answer with a capability"));
            let made = before.iter().filter(|op| matches!(op, Op::Copy { .. }));
            assert_eq!(made.count(), copies, "method {method}");
            // Not before the kernel has sent them.
            let gone = after.iter().filter(|op| matches!(op, Op::Delete(_)));
            assert_eq!(gone.count(), copies, "method {method}");
            assert_eq!(desk.remembers(), (0, 0));
            desk.check_with_a_session();
        }
        drop(s);
        desk.check();
        client.check();
    }
}

/// The kept answer keeps its own copy until the client has it.
#[test]
fn a_kept_answer_keeps_its_capability() {
    let (_, desk, client) = world();
    let mut s = client.session(&desk, 0);
    client.k.fault([Fault::CancelAfter]);
    let e = call(&mut s, GIVE, &NOW, ask(1), &[]).unwrap_err();
    // The session's badge, and the copy.
    desk.process.check_but(2, 3 + 2);
    let got = call(
        &mut s,
        GIVE,
        &CallOptions::again(e.sent.unwrap()),
        ask(1),
        &[],
    );
    client.delete(got.unwrap().caps[0]);
    desk.check_with_a_session();
    drop(s);
    client.check();
}

/// A session of another server's would take a call for its new badge, on the
/// caller's time. The answer that would share one is an error, as when the
/// other server refuses, and nothing is sent.
#[test]
fn it_calls_no_other_server() {
    let node = Node::new();
    let mut desk = Desk::new(&node, Loop::Passive);
    let other = Desk::new(&node, Loop::Run);
    desk.shares(&other);
    let client = Client::new(&node, 0);
    let mut s = client.session(&desk, 0);
    call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
    other.did();
    for (method, n) in [(LEND, 2), (GIVE, 2), (LEND, 7), (GIVE, 7)] {
        desk.did();
        let e = call(&mut s, method, &NOW, ask(n), &[]).unwrap_err();
        assert_eq!(e.name, "internal", "method {method}, {n}");
        let ops = desk.did();
        assert!(!ops.contains(&"call"), "method {method}, {n}: {ops:?}");
        desk.process.check_but(1, 3 + 1);
    }
    assert_eq!(other.did(), [""; 0]);
    // Its own object it shares still.
    let got = call(&mut s, LEND, &NOW, ask(1), &[]).unwrap();
    client.delete(got.caps[0]);
}

// ---- The answer's memory ----------------------------------------------------

/// What an earlier answer held is gone when the next one is written.
#[test]
fn the_answers_memory_is_zeroed_each_turn() {
    let (node, desk, client) = world();
    let cap = client.cap(&desk, 0);
    let buf = Rc::new(RefCell::new(vec![0xAA; 960]));
    let (server, shop, b) = (desk.server.clone(), desk.shop.clone(), buf.clone());
    node.serve(&desk.k, desk.endpoint, move || {
        let (mut shop, mut b) = (shop.borrow_mut(), b.borrow_mut());
        let stop = server.borrow_mut().run(&mut shop, &mut b);
        assert_eq!(stop, Stop::Canceled);
    });
    // The longest first. An error's answer is the shortest.
    let refuse = desk::Ask {
        how: how::REFUSE,
        n: 0,
    };
    for (n, octets) in [
        request(GIVE, id(1), 0, &body(ask(1), &[])),
        request(PEEK, id(2), 0, &body(ask(0), &[])),
        request(PEEK, id(3), 0, &body(refuse, &[])),
    ]
    .into_iter()
    .enumerate()
    {
        let (answer, caps) = raw(&client, cap, &octets).unwrap();
        (0..caps).for_each(|i| assert!(client.k.delete(client.k.slot(101 + u64::from(i)))));
        let b = buf.borrow();
        let (head, rest) = b.split_at(answer.len());
        assert_eq!(head, answer, "answer {n}");
        assert!(rest.iter().all(|o| *o == 0), "answer {n}: {rest:x?}");
    }
    // Too short for an answer: nothing is received.
    let mut shop = desk.shop.borrow_mut();
    let stop = desk.server.borrow_mut().run(&mut shop, &mut [0; 959]);
    assert_eq!(stop, Stop::NoRoom);
}

// ---- What stops it ----------------------------------------------------------

/// The server's `reply_recv` goes wrong, or finds something gone.
fn stops(goes: impl FnOnce(&Desk) -> Option<Fault> + 'static) -> (Desk, Client, Got) {
    let (_, desk, client) = world();
    let cap = client.cap(&desk, 0);
    raw(&client, cap, &ask_for(PEEK, 9)).unwrap();
    desk.did();
    let desk = Rc::new(desk);
    let d = Rc::downgrade(&desk);
    let answers = |o: &Op| matches!(o, Op::ReplyRecv { .. });
    let k = desk.k.clone();
    k.before(answers, move || goes(&d.upgrade().unwrap()));
    let got = raw(&client, cap, &ask_for(RUN, 1)).map(|(o, _)| assert!(is_reply(&o)));
    let desk = Rc::into_inner(desk).unwrap();
    (desk, client, got)
}

type Got = Result<(), Stopped>;

/// What the loop does when `reply_recv` says that its receive ended, which
/// comes after the answer. On a real kernel an idle passive server isn't told:
/// it has no context, so it doesn't run again (`aspis_session::server`'s
/// module docs). The fake kernel's threads need none, so this shows only what
/// the loop makes of the two results.
#[test]
fn the_end_of_its_receive_comes_after_the_answer() {
    // A cancel. The answer is judged, and a loop that is run again goes on.
    let (desk, client, got) = stops(|_| Some(Fault::CancelBefore));
    assert_eq!(got, Ok(()));
    assert_eq!(desk.remembers().0, 0);
    assert_eq!(*desk.seen.borrow(), []);
    let cap = client.cap(&desk, 0);
    raw(&client, cap, &ask_for(RUN, 2)).unwrap();
    // The endpoint's end.
    let (desk, _, got) = stops(|_| Some(Fault::Gone));
    assert_eq!(got, Ok(()));
    assert_eq!(*desk.seen.borrow(), [Turn::Stop(Stop::EndpointGone)]);
    assert_eq!(desk.remembers().0, 0);
}

/// Whoever gave the server its endpoint takes it back during a method. The
/// kernel sends nothing then. A plain reply would take the server's context
/// away, and nobody would lend it one to stop with. So the call ends with the
/// reply object, which brings the guardian, and the answer isn't forgotten.
#[test]
fn an_endpoint_that_goes_ends_the_call_and_not_the_server() {
    let (desk, _, got) = stops(|d| {
        assert!(d.k.delete(d.endpoint));
        None
    });
    assert_eq!(got, Err(Stopped::ServerExited));
    assert_eq!(*desk.seen.borrow(), [Turn::Stop(Stop::EndpointGone)]);
    assert_eq!(desk.rescues.load(Relaxed), 1);
    assert_eq!(desk.remembers().0, 1);
    assert!(desk.k.holds(desk.reply).is_none());
    assert!(!desk.did().contains(&"reply"));
}

#[test]
fn a_refusal_that_is_a_bug_breaks_it() {
    for reply_goes in [false, true] {
        let (desk, _, got) = stops(move |d| {
            if reply_goes {
                assert!(d.k.delete(d.reply));
                return None;
            }
            Some(Fault::Refuse)
        });
        assert_eq!(got, Err(Stopped::ServerExited));
        assert_eq!(*desk.seen.borrow(), [Turn::Stop(Stop::Broken)]);
        assert!(desk.k.holds(desk.reply).is_none());
        assert_eq!(desk.remembers().0, 1, "an answer that nobody got");
    }
}

/// Neither of these comes on a marked endpoint.
#[test]
fn plain_sends_never_reach_it() {
    let (_, desk, client) = world();
    let cap = client.cap(&desk, 0);
    raw(&client, cap, &ask_for(PEEK, 9)).unwrap();
    desk.did();
    let k = &client.k;
    let limit = Some(k.now() + 100);
    assert!(k.send(cap, &ask_for(RUN, 1), &[None; 3], limit).is_err());
    k.nb_send(cap, &ask_for(RUN, 2));
    assert_eq!(desk.did(), [""; 0]);
    assert_eq!(desk.shop.borrow().total, 1);
}

/// Another client's call is served while one is kept, and the first one's
/// retry takes nothing from it.
#[test]
fn two_badges_have_their_own_answers() {
    let (_, desk, client) = world();
    let two = [client.cap(&desk, 0), client.cap(&desk, 1)];
    let ran = Cell::new(0);
    for n in 1..=20_u8 {
        let on = two[usize::from(n) % 2];
        let left = n % 3 == 0;
        let one = client.k.post(on, &ask_for(RUN, n));
        if left {
            let k = client.k.clone();
            desk.k.on_arrival(move || k.leave(one));
        }
        let other = two[(usize::from(n) + 1) % 2];
        raw(&client, other, &ask_for(PEEK, 100 + n)).unwrap();
        ran.set(ran.get() + 1);
        assert_eq!(desk.remembers().0, usize::from(left), "call {n}");
        if left {
            raw(&client, on, &ask_for(RUN, n)).unwrap();
            assert_eq!(desk.remembers().0, 0, "call {n}");
        }
    }
    let shop = desk.shop.borrow();
    assert_eq!((shop.most(), shop.total), (1, 2 * ran.get()));
}
