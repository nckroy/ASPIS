// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client's end of a stream (docs/design/call-language.md, "Local pull with
//! credit"), against a real server on the fake kernel: that no wakeup is
//! lost, that every wait has its limit, and when a stream stays open.

#[path = "common/desk.rs"]
mod desk;

use std::{cell::RefCell, rc::Rc};

use aspis_call::{
    stream::{EndReason, StreamEntry},
    streams::Pulled as Says,
};
use aspis_session::{
    Kernel, Session, Until,
    stream::{Pull, Pulled},
    testing::{Fault, Node, Op, Thread},
};
use desk::{Client, Desk, Loop, PEEK, Shop, WATCH, ask, call};
use idl_rt::{
    channel::CallOptions,
    error::{LocalError, Outcome, RpcError},
    rpc::v1::errors::detail,
    view::Unknown,
};

const NEXT: u16 = 0xFF01;
const END: u16 = 0xFF02;
const READY: u16 = 0xFF03;
const CLOSE: u16 = 0xFF04;

/// What a `next` gave, kept.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Got {
    /// The positions.
    Items(Vec<u64>),
    End(EndReason, bool),
    Error(&'static str, Outcome),
}

fn got(r: Result<Pulled<'_>, LocalError>) -> Got {
    match r {
        Ok(Pulled::Batch(b)) => Got::Items(
            b.iter()
                .map(|e| match e {
                    StreamEntry::Item { position, item } => {
                        assert_eq!(item, position.to_be_bytes());
                        position
                    }
                    e => panic!("{e:?}"),
                })
                .collect(),
        ),
        Ok(Pulled::End(e)) => Got::End(e.reason, e.error.is_some()),
        Err(e) => Got::Error(e.error.name().unwrap(), e.outcome),
    }
}

fn late(outcome: Outcome) -> Got {
    Got::Error("deadline_passed", outcome)
}
const LATE: Got = Got::Error("deadline_passed", Outcome::Unreachable);
const CANCELED: Got = Got::Error("canceled", Outcome::Unreachable);
const INTERNAL: Got = Got::Error("internal", Outcome::Refused);

fn is_call(op: &Op, method: u16) -> bool {
    matches!(op, Op::Call(s) if s.method() == method)
}
/// The operations that a stream's client waits in or reads with.
const PULL: fn(&Op) -> bool = |op| is_call(op, NEXT);
const ASK: fn(&Op) -> bool = |op| is_call(op, READY);
const COUNT: fn(&Op) -> bool = |op| matches!(op, Op::Count(_));
const WAIT: fn(&Op) -> bool = |op| matches!(op, Op::Wait { .. });

struct World {
    node: Node,
    desk: Desk,
    client: Client,
}

impl World {
    fn new() -> World {
        let node = Node::new();
        World {
            desk: Desk::new(&node, Loop::Turn),
            client: Client::new(&node, 0),
            node,
        }
    }

    /// A session, on which this opens the desk's only stream.
    fn session(&self) -> (Session<'static, Thread>, u32) {
        let mut s = self.client.session(&self.desk, 0);
        let open = call(&mut s, WATCH, &CallOptions::default(), ask(0), &[]);
        self.client.k.take_ops();
        (s, open.unwrap().stream.unwrap().stream)
    }

    /// The server makes this many items, whenever it is called.
    fn pushes(&self, n: usize) -> impl FnOnce() + 'static {
        let shop = self.desk.shop.clone();
        move || (0..n).for_each(|_| shop.borrow_mut().push(1))
    }

    fn push(&self, n: usize) {
        self.pushes(n)();
    }

    /// From now on, this is what comes after the last item.
    fn over(&self, says: Says) -> impl FnOnce() + 'static {
        let shop = self.desk.shop.clone();
        move || shop.borrow_mut().over = Some(says)
    }

    /// The server receives nothing, from when this is called.
    fn stops(&self) -> impl FnOnce() + 'static {
        let (node, k, on) = (self.node.clone(), self.desk.k.clone(), self.desk.endpoint);
        move || node.stop(&k, on)
    }

    /// What the client did since the last time, but for its slots.
    fn did(&self) -> Vec<&'static str> {
        let of = |op: Op| match op {
            Op::Call(s) => Some(match s.method() {
                NEXT => "pull",
                READY => "ready",
                END => "end",
                CLOSE => "close",
                m => panic!("{m:#x}"),
            }),
            Op::Count(_) => Some("count"),
            Op::Wait { .. } => Some("wait"),
            _ => None,
        };
        let ops = self.client.k.take_ops();
        ops.into_iter().filter_map(of).collect()
    }

    /// Both ends have nothing left.
    fn done(self) {
        assert_eq!(self.desk.streams(), 0);
        assert_eq!(self.node.lost(), 0);
        self.client.check();
        self.desk.check();
    }
}

const FIRST: [&str; 5] = ["pull", "ready", "count", "pull", "wait"];

#[test]
fn it_pulls_as_long_as_there_are_items() {
    let w = World::new();
    let (mut s, id) = w.session();
    w.push(5);
    let mut p = Pull::new(&mut s, id, 0, 3);
    let until = Until::At(2_000);
    assert_eq!(got(p.next(until)), Got::Items(vec![1, 2, 3]));
    assert_eq!(p.after(), 3);
    assert_eq!(got(p.next(until)), Got::Items(vec![4, 5]));
    assert_eq!(w.did(), ["pull", "pull"]);
    // Dropping it ends the stream, and the session goes on.
    drop(p);
    assert_eq!((w.did(), w.desk.streams()), (vec!["end"], 0));
    drop(s);
    assert_eq!(w.did(), ["close"]);
    w.done();
}

#[test]
fn it_waits_only_after_an_empty_pull() {
    let w = World::new();
    let (mut s, id) = w.session();
    let mut p = Pull::new(&mut s, id, 0, 3);
    w.node.at(1_050, w.pushes(1));
    assert_eq!(got(p.next(Until::Never)), Got::Items(vec![1]));
    assert_eq!(w.node.now(), 1_050);
    let more = ["count", "pull"];
    assert_eq!(w.did(), [&FIRST[..], &more[..]].concat());
    // It has the eventcount now, and pulls first each time. The last count is
    // from before that pull, so it needs no other to wait.
    w.node.at(1_100, w.pushes(2));
    assert_eq!(got(p.next(Until::Never)), Got::Items(vec![2, 3]));
    let again = ["pull", "wait", "count", "pull"];
    assert_eq!(w.did(), again);
    drop(p);
    drop(s);
    w.done();
}

/// The item came after the pull was answered, as nothing, and before the
/// client heard so. The count was read before that pull, so the wait is over
/// before it begins.
#[test]
fn an_item_between_the_count_and_the_empty_answer_is_found() {
    let w = World::new();
    let (mut s, id) = w.session();
    let mut p = Pull::new(&mut s, id, 0, 3);
    let (server, shop) = (w.desk.server.clone(), w.desk.shop.clone());
    let mut messages = 0;
    w.node.serve(&w.desk.k, w.desk.endpoint, move || {
        let mut shop = shop.borrow_mut();
        server.borrow_mut().turn(&mut *shop, &mut [0; 960]);
        messages += 1;
        // The first pull, the eventcount, and then the pull after the count.
        if messages == 3 {
            shop.push(1);
        }
    });
    // A lost wakeup would wait until the next pull, 30 s later.
    assert_eq!(got(p.next(Until::Never)), Got::Items(vec![1]));
    assert_eq!(w.node.now(), 1_000);
    assert_eq!(w.did(), [&FIRST[..], &["count", "pull"]].concat());
    w.desk.serve(Loop::Turn);
    drop(p);
    drop(s);
    w.done();
}

#[test]
fn an_item_between_the_empty_pull_and_the_wait_is_found() {
    let w = World::new();
    let (mut s, id) = w.session();
    let mut p = Pull::new(&mut s, id, 0, 3);
    let push = w.pushes(1);
    w.client.k.before(WAIT, || {
        push();
        None
    });
    assert_eq!(got(p.next(Until::Never)), Got::Items(vec![1]));
    assert_eq!(w.node.now(), 1_000);
    drop(p);
    drop(s);
    w.done();
}

/// Where the client is when its limit passes: in the call for the eventcount,
/// in a pull, and in a wait.
#[test]
fn a_limit_that_passes_leaves_the_stream_open() {
    for (at, op) in [("ready", ASK), ("pull", PULL), ("wait", WAIT)] {
        // Its own limit; the served request's, with none of its own and with
        // a later one; and its own again, that request's being later.
        for (until, served) in [
            (Until::At(1_400), None),
            (Until::Never, Some(1_400)),
            (Until::At(1_900), Some(1_400)),
            (Until::At(1_400), Some(1_900)),
        ] {
            println!("{at}, {until:?} in {served:?}");
            let w = World::new();
            let (mut s, id) = w.session();
            let mut p = Pull::new(&mut s, id, 0, 3);
            let guard = served.map(|d| w.client.k.serve(Some(d)));
            let stop = w.stops();
            w.client.k.before(op, || {
                stop();
                None
            });
            assert_eq!(got(p.next(until)), LATE);
            assert_eq!(w.node.now(), 1_400);
            // A next one with no time left ends at once.
            assert_eq!(got(p.next(until)), LATE);
            assert_eq!((w.node.now(), w.desk.streams()), (1_400, 1));
            drop(guard);
            // Nothing was lost.
            w.desk.serve(Loop::Turn);
            w.push(1);
            assert_eq!(got(p.next(Until::At(2_000))), Got::Items(vec![1]));
            drop(p);
            drop(s);
            w.done();
        }
    }
}

/// The limit is worked out once, and the served request's deadline stands
/// beside the caller's own, from one `next` to the next.
#[test]
fn a_served_requests_deadline_stands() {
    let w = World::new();
    let (mut s, id) = w.session();
    let served = w.client.k.serve(Some(1_300));
    let mut p = Pull::new(&mut s, id, 0, 3);
    // It holds against a later one too, and an earlier one against it.
    assert_eq!(got(p.next(Until::At(1_200))), LATE);
    assert_eq!(w.node.now(), 1_200);
    for until in [Until::At(1_900), Until::Never] {
        assert_eq!(got(p.next(until)), LATE);
        assert_eq!(w.node.now(), 1_300);
    }
    // Every call and every wait had it.
    let limits: Vec<_> = (w.client.k.take_ops().into_iter())
        .filter_map(|op| match op {
            Op::Call(s) => Some(s.deadline),
            Op::Wait { deadline, .. } => Some(deadline),
            _ => None,
        })
        .collect();
    let n = limits.iter().filter(|l| **l == Some(1_200)).count();
    assert_eq!(limits[..n], vec![Some(1_200); n]);
    assert_eq!(limits[n..], vec![Some(1_300); limits.len() - n]);
    assert!(n >= 4 && limits.len() > n, "{limits:?}");
    drop(served);
    drop(p);
    drop(s);
    w.done();
}

#[test]
fn a_canceled_thread_leaves_the_stream_open() {
    // In a wait, from outside.
    let w = World::new();
    let (mut s, id) = w.session();
    let mut p = Pull::new(&mut s, id, 0, 3);
    let k = w.client.k.clone();
    w.node.at(1_200, move || k.cancel());
    assert_eq!(got(p.next(Until::Never)), CANCELED);
    assert_eq!((w.node.now(), w.desk.streams()), (1_200, 1));
    w.push(1);
    assert_eq!(got(p.next(Until::Never)), Got::Items(vec![1]));
    // In a pull, before the server has it and after.
    for (f, outcome) in [
        (Fault::CancelBefore, Outcome::Unreachable),
        (Fault::CancelAfter, Outcome::Indeterminate),
    ] {
        w.client.k.fault([f]);
        assert_eq!(got(p.next(Until::Never)), Got::Error("canceled", outcome));
        assert_eq!(w.desk.streams(), 1);
    }
    w.client.k.fault([Fault::TimeOutAfter]);
    let last = got(p.next(Until::At(1_500)));
    assert_eq!(last, late(Outcome::Indeterminate));
    w.push(1);
    assert_eq!(got(p.next(Until::Never)), Got::Items(vec![2]));
    drop(p);
    drop(s);
    w.done();
}

/// A stream whose client waits is pulled every 30 s, and one whose client
/// gives up often is pulled each time. So neither is idle for 60.
#[test]
fn a_quiet_stream_stays_open() {
    let w = World::new();
    let (mut s, id) = w.session();
    let mut p = Pull::new(&mut s, id, 0, 3);
    w.node.at(201_000, w.pushes(1));
    assert_eq!(got(p.next(Until::Never)), Got::Items(vec![1]));
    assert_eq!(w.node.now(), 201_000);
    w.did();
    for _ in 0..200 {
        assert_eq!(got(p.next(Until::At(w.node.now() + 1_000))), LATE);
    }
    w.push(1);
    assert_eq!(got(p.next(Until::Never)), Got::Items(vec![2]));
    drop(p);
    drop(s);
    w.done();
}

/// A read of the count or a wait that fails, on a stream that the server has
/// ended: the next pull says so.
#[test]
fn a_failed_read_or_wait_finds_the_end() {
    let overloaded = RpcError::Overloaded(detail::Overloaded {
        unknown_: Unknown::default(),
    });
    let ends = [
        (Says::End(EndReason::COMPLETE), EndReason::COMPLETE, false),
        (Says::End(EndReason::EXPIRED), EndReason::EXPIRED, false),
        (Says::Error(overloaded), EndReason::ERROR, true),
    ];
    for op in [COUNT, WAIT] {
        for (says, reason, error) in ends.clone() {
            let w = World::new();
            let (mut s, id) = w.session();
            let mut p = Pull::new(&mut s, id, 0, 3);
            let over = w.over(says);
            w.client.k.before(op, || {
                over();
                Some(Fault::Gone)
            });
            let end = Got::End(reason, error);
            assert_eq!(got(p.next(Until::Never)), end);
            assert_eq!(w.did().last(), Some(&"pull"));
            // It says so again, with nothing sent, and has nothing to close.
            assert_eq!(got(p.next(Until::Never)), end);
            drop(p);
            assert_eq!(w.did(), [] as [&str; 0]);
            drop(s);
            w.done();
        }
    }
}

/// One that fails once, on a stream that goes on: nothing is lost, and each
/// entry makes up for a failure.
#[test]
fn a_read_or_wait_may_fail_once_between_entries() {
    for op in [COUNT, WAIT] {
        let w = World::new();
        let (mut s, id) = w.session();
        let mut p = Pull::new(&mut s, id, 0, 3);
        for n in 1..=5 {
            w.client.k.before(op, || Some(Fault::Refuse));
            w.node.at(w.node.now() + 50, w.pushes(1));
            assert_eq!(got(p.next(Until::Never)), Got::Items(vec![n]));
        }
        assert_eq!(w.node.now(), 1_250);
        drop(p);
        drop(s);
        w.done();
    }
}

#[test]
fn a_second_failure_closes_the_stream() {
    for first in [COUNT, WAIT] {
        for second in [COUNT, WAIT] {
            let w = World::new();
            let (mut s, id) = w.session();
            let mut p = Pull::new(&mut s, id, 0, 3);
            let k = w.client.k.clone();
            w.client.k.before(first, move || {
                k.before(second, || Some(Fault::Refuse));
                Some(Fault::Refuse)
            });
            assert_eq!(got(p.next(Until::Never)), INTERNAL);
            assert_eq!(w.did().last(), Some(&"end"));
            assert_eq!(w.desk.streams(), 0);
            assert_eq!(
                got(p.next(Until::Never)),
                Got::End(EndReason::CLOSED, false)
            );
            drop(p);
            assert_eq!(w.did(), [] as [&str; 0]);
            drop(s);
            w.done();
        }
    }
}

/// The pull after a failure fails too: its error is the one to know.
#[test]
fn a_pull_that_fails_after_a_failure_closes_the_stream() {
    for op in [COUNT, WAIT] {
        let w = World::new();
        let (mut s, id) = w.session();
        let mut p = Pull::new(&mut s, id, 0, 3);
        let k = w.client.k.clone();
        w.client.k.before(op, move || {
            k.before(PULL, || Some(Fault::Refuse));
            Some(Fault::Gone)
        });
        assert_eq!(got(p.next(Until::Never)), INTERNAL);
        assert_eq!(w.did().last(), Some(&"end"));
        assert_eq!(
            got(p.next(Until::Never)),
            Got::End(EndReason::CLOSED, false)
        );
        drop(p);
        drop(s);
        w.done();

        // But not one that only took too long.
        let w = World::new();
        let (mut s, id) = w.session();
        let mut p = Pull::new(&mut s, id, 0, 3);
        let (k, stop) = (w.client.k.clone(), w.stops());
        w.client.k.before(op, move || {
            k.before(PULL, || {
                stop();
                None
            });
            Some(Fault::Gone)
        });
        assert_eq!(got(p.next(Until::At(1_300))), LATE);
        assert_eq!((w.node.now(), w.desk.streams()), (1_300, 1));
        w.desk.serve(Loop::Turn);
        w.push(1);
        assert_eq!(got(p.next(Until::Never)), Got::Items(vec![1]));
        drop(p);
        drop(s);
        w.done();
    }
}

/// A pull that fails by itself changes nothing.
#[test]
fn a_failed_pull_is_the_callers_to_repeat() {
    let w = World::new();
    let (mut s, id) = w.session();
    let mut p = Pull::new(&mut s, id, 0, 3);
    for _ in 0..3 {
        w.client.k.fault([Fault::Refuse]);
        assert_eq!(got(p.next(Until::Never)), INTERNAL);
    }
    w.push(1);
    assert_eq!(got(p.next(Until::Never)), Got::Items(vec![1]));
    drop(p);
    drop(s);
    w.done();
}

/// The server ends the stream between the empty pull and the request for its
/// eventcount, which it then doesn't know.
#[test]
fn a_stream_that_ends_before_its_eventcount_comes_has_ended() {
    let w = World::new();
    let (mut s, id) = w.session();
    let mut p = Pull::new(&mut s, id, 0, 3);
    let node = w.node.clone();
    let other = Client::new(&node, 1);
    let mut busy = other.session(&w.desk, 1);
    w.client.k.before(ASK, move || {
        node.pass(60_000);
        // Each message has the server look at some of its streams.
        for _ in 0..16 {
            call(&mut busy, PEEK, &CallOptions::default(), ask(0), &[]).unwrap();
        }
        None
    });
    assert_eq!(
        got(p.next(Until::Never)),
        Got::End(EndReason::CLOSED, false)
    );
    assert_eq!(w.did(), ["pull", "ready", "pull"]);
    drop(p);
    drop(s);
    w.done();
}

#[test]
fn a_session_that_ends_takes_its_stream() {
    let w = World::new();
    let (mut s, id) = w.session();
    let mut p = Pull::new(&mut s, id, 0, 3);
    let (server, shop) = (w.desk.server.clone(), w.desk.shop.clone());
    let payer = w.desk.accounts[0];
    // It ends while the client waits, which the server's advance wakes.
    w.node.at(1_100, move || {
        let mut server = server.borrow_mut();
        let (core, port) = server.split();
        core.end_sessions_of(payer, &mut *shop.borrow_mut(), port);
    });
    let gone = Got::Error("session_ended", Outcome::Unreachable);
    assert_eq!(got(p.next(Until::Never)), gone);
    assert_eq!(w.node.now(), 1_100);
    drop(p);
    drop(s);
    w.done();
}

/// A position that was given before.
#[test]
fn a_server_that_breaks_the_rules_loses_the_stream() {
    let w = World::new();
    let (mut s, id) = w.session();
    w.push(1);
    w.desk.shop.borrow_mut().repeats = true;
    let mut p = Pull::new(&mut s, id, 0, 3);
    assert_eq!(got(p.next(Until::Never)), Got::Items(vec![1]));
    let broken = Got::Error("malformed", Outcome::Indeterminate);
    assert_eq!(got(p.next(Until::Never)), broken);
    assert_eq!(w.did(), ["pull", "pull", "end"]);
    assert_eq!(
        got(p.next(Until::Never)),
        Got::End(EndReason::CLOSED, false)
    );
    drop(p);
    drop(s);
    w.done();
}

/// Runs `f` at this count, or as soon after it as the server isn't in the
/// middle of a turn. A fault can have a wait pass there.
fn when_free(node: &Node, desk: &Desk, at: u64, f: fn(&mut Shop)) {
    fn go(node: Node, shop: Rc<RefCell<Shop>>, at: u64, f: fn(&mut Shop)) {
        let to = node.clone();
        node.at(at, move || {
            if let Ok(mut shop) = shop.try_borrow_mut() {
                return f(&mut shop);
            }
            let next = to.now() + 1;
            go(to, shop, next, f);
        });
    }
    go(node.clone(), desk.shop.clone(), at, f);
}

/// Whatever fails, the client gets the items in order with none left out,
/// until it gives up or the stream ends, and no slot is lost.
#[test]
fn a_failure_anywhere_loses_nothing() {
    let run = |fault: Option<(usize, Fault)>| {
        let w = World::new();
        let (mut s, id) = w.session();
        w.push(1);
        for at in [1_100, 1_200, 40_000] {
            when_free(&w.node, &w.desk, at, |shop| {
                shop.push(1);
                shop.push(1);
            });
        }
        when_free(&w.node, &w.desk, 41_000, |shop| {
            shop.push(1);
            shop.over = Some(Says::End(EndReason::COMPLETE));
        });
        if let Some((n, f)) = fault {
            w.client.k.fault_at(n, f);
        }
        let mut p = Pull::new(&mut s, id, 0, 3);
        let (mut last, mut tries) = (0, 0);
        loop {
            tries += 1;
            assert!(tries < 20, "it never ends");
            match got(p.next(Until::At(w.node.now() + 20_000))) {
                Got::Items(v) => {
                    assert!(!v.is_empty());
                    for n in v {
                        assert_eq!(n, last + 1);
                        last = n;
                    }
                }
                Got::End(why, _) => {
                    let all = (EndReason::COMPLETE, 8);
                    assert!((why, last) == all || why == EndReason::CLOSED);
                    break;
                }
                Got::Error(..) => {}
            }
        }
        drop(p);
        drop(s);
        let ops = w.client.k.take_ops();
        // An `end` or a `close` that failed leaves the server's side open.
        if fault.is_none() {
            assert_eq!(last, 8);
            w.done();
        } else {
            assert_eq!(w.node.lost(), 0);
            w.client.check();
        }
        ops
    };
    let mut tried = 0;
    for (n, op) in run(None).iter().enumerate() {
        let faults = match op {
            // One that fails loses its slot (tests/space.rs).
            Op::Delete(_) => continue,
            Op::Call(_) => &Fault::ALL[..],
            Op::Wait { .. } => &[Fault::Refuse, Fault::TimeOutBefore, Fault::CancelBefore],
            _ => &[Fault::Refuse],
        };
        for f in faults {
            println!("operation {n}, {op:?}: {f:?}");
            run(Some((n, *f)));
            tried += 1;
        }
    }
    assert!(tried > 80, "{tried}");
}
