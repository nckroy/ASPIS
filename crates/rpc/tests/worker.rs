// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One worker of the network server and one manager, a job at a time (C29).
//! Whatever comes of a job, no slot is lost and no session is left open.

#[path = "../../session/tests/common/plain.rs"]
mod plain;

use aspis_call::{header::RequestId, testing::net};
use aspis_rpc::calls::{Body, Brought, End, Pass, What};
use aspis_rpc::threads::{ASKS, Worker};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    testing::{Fault, Op, Thread},
};
use idl_rt::cap::Rights;
use idl_rt::error::Outcome;
use plain::{CLOSE, Plain, SESSION};

const BIND: u16 = 1;
const EXPORTED: u16 = 0xFF09;
const DUP: u16 = 0xFF08;
/// What a call needs, and no more.
const CALLS: Rights = Rights(10);
const PEER: [u8; 32] = [7; 32];
/// The badge of the session that the manager gives.
const GIVEN: u64 = 77;

/// A manager that gives as many sessions as the test says, and answers
/// `session_exported` with this body, which has to be empty.
fn manager(sessions: usize, exported: &'static [u8]) -> Plain {
    Plain::new(Box::new(move |r, k: &Thread, w| {
        let mut gives = [None; 3];
        match r.head.method {
            EXPORTED => w.put(exported).unwrap(),
            BIND => {
                w.put(&[1, 2, 3]).unwrap();
                for (i, to) in gives.iter_mut().enumerate().take(sessions) {
                    let at = k.slot(10 + i as u64);
                    k.mint(k.slot(1), at, GIVEN + i as u64).unwrap();
                    *to = Some(at);
                }
            }
            // Its body is a capability's index and an empty tail.
            DUP => {
                w.put(&[0, 0, 0, 0, 0]).unwrap();
                let at = k.slot(10);
                k.mint(k.slot(1), at, DUPLICATE).unwrap();
                gives[0] = Some(at);
            }
            _ => {}
        }
        gives
    }))
}

/// The engine's part: an endpoint that says which of the capabilities that a
/// worker shows it are its own. The worker's capability for it, which is
/// there for good.
fn engine(p: &Plain) -> CSlot {
    let k = p.node.process();
    let at = |i| k.slot(i);
    let (endpoint, reply, receive) = (at(1), at(2), [at(3), at(4), at(5)]);
    k.endpoint(endpoint);
    k.reply_object(reply);
    let asks = p.client.slot(ENGINE);
    p.node
        .give((&k, endpoint), (&p.client, asks), SESSION, ASKS);
    p.node.give(
        (&k, endpoint),
        (&p.client, p.client.slot(OWN)),
        SESSION,
        OWN,
    );
    let me = k.clone();
    p.node.serve(&k, endpoint, move || {
        while let Ok(d) = me.recv(endpoint, reply, &receive, None) {
            assert_eq!((d.badge, d.data.as_slice()), (ASKS, &[3][..]));
            let mut octets = Vec::new();
            for i in 0..3 {
                let is_own = d.unwrapped & (1 << i) != 0;
                let badge = if is_own { d.badges.as_slice()[i] } else { 0 };
                octets.extend(badge.to_be_bytes());
            }
            me.reply(reply, &octets, &[None; 3]).unwrap();
            receive.iter().for_each(|c| {
                me.delete(*c);
            });
        }
    });
    asks
}

/// The methods of the worker's calls to the manager since the last time.
fn called(p: &Plain) -> Vec<u16> {
    let ops = p.client.take_ops().into_iter();
    let of = |op| match op {
        Op::Call(s) if s.octets.len() > 1 => Some(s.method()),
        _ => None,
    };
    ops.filter_map(of).collect()
}

/// The client has these, and what is there for good.
fn check(p: &Plain, has: &[CSlot]) {
    let fixed = [ENGINE, OWN].map(|i| p.client.slot(i));
    let mut all = [has, &fixed].concat();
    all.sort_unstable_by_key(|c| c.address);
    p.check(&all);
}

/// The slots of the worker's capability for the engine, and of a badge of
/// the engine's, which is this one.
const ENGINE: u64 = 20;
const OWN: u64 = 21;
/// The badge that the manager makes when it is asked for another.
const DUPLICATE: u64 = 88;

fn bind(on: CSlot, p: &Plain) -> What<CSlot> {
    call(on, p, true, Vec::new())
}

fn call(on: CSlot, p: &Plain, bind: bool, caps: Vec<Pass<CSlot>>) -> What<CSlot> {
    let deadline = p.node.now() + 500;
    let n = caps.len() as u8;
    What::Call {
        on,
        message: net::request(BIND, RequestId([3; 16]), deadline, &[n]),
        caps,
        body: None,
        deadline,
        peer: PEER,
        bind,
    }
}

fn close(on: CSlot) -> What<CSlot> {
    What::Close { on: vec![on] }
}

fn no(end: End<CSlot>) -> (&'static str, Outcome, bool) {
    match end {
        End::Error {
            outcome,
            error,
            ended,
            ..
        } => (error.name().unwrap(), outcome, ended),
        end => panic!("{end:?}"),
    }
}

/// The sessions of an answer.
fn brought(end: End<CSlot>) -> Vec<Brought<CSlot>> {
    match end {
        End::Answer { sessions, .. } => sessions,
        end => panic!("{end:?}"),
    }
}

#[test]
fn a_session_is_marked_before_anybody_has_it() {
    let p = manager(1, &[]);
    let on = p.give(1, 5);
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let End::Answer { body, sessions, .. } = worker.run(&bind(on, &p), &mut []) else {
        panic!("no answer");
    };
    assert_eq!(body, Body::Short(vec![1, 2, 3]));
    let [
        Brought {
            cap: session,
            own: None,
        },
    ] = sessions[..]
    else {
        panic!("{sessions:?}");
    };
    assert_eq!(p.client.holds(session).unwrap().badge, GIVEN);
    assert_eq!(called(&p), [BIND, EXPORTED]);
    // The engine takes it. Then it is no business of the worker's.
    let taken = p.client.slot(2);
    p.client.move_to(session, taken).unwrap();
    assert_eq!(worker.run(&close(taken), &mut []), End::Closed);
    assert_eq!(*p.closed.borrow(), [GIVEN]);
    let has = [on, taken];
    check(&p, &has);

    // It has no room for this one, and gives it back.
    let sessions = brought(worker.run(&bind(on, &p), &mut []));
    let end = worker.run(&close(sessions[0].cap), &mut []);
    assert_eq!(end, End::Closed);
    assert_eq!(p.closed.borrow().len(), 2);
    check(&p, &has);
}

#[test]
fn a_session_that_does_not_go_is_closed() {
    // Its manager can't be told, or gives none.
    for (sessions, exported, calls) in [
        (1, &[1][..], &[BIND, EXPORTED, CLOSE][..]),
        (2, &[1], &[BIND, EXPORTED, CLOSE, CLOSE]),
    ] {
        let p = manager(sessions, exported);
        let on = p.give(1, 5);
        let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
        let end = worker.run(&bind(on, &p), &mut []);
        let failed = ("capability_not_remotable", Outcome::Failed, false);
        assert_eq!(no(end), failed);
        assert_eq!(called(&p), calls);
        assert_eq!(p.closed.borrow().len(), sessions);
        check(&p, &[on]);
    }
    let p = manager(0, &[]);
    let on = p.give(1, 5);
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    assert_eq!(brought(worker.run(&bind(on, &p), &mut [])), []);
    check(&p, &[on]);
}

/// What the other node hears, for each way that a call ends without an
/// answer, of a bind and of a call on a session.
#[test]
fn a_call_that_gets_no_answer() {
    use Outcome::{Indeterminate, Unreachable};
    let late = ("deadline_passed", Unreachable, false);
    let canceled = ("canceled", Unreachable, false);
    let exited = ("indeterminate", Indeterminate, true);
    let gone = ("session_ended", Unreachable, true);
    let no_manager = ("unreachable", Unreachable, false);
    let refused = ("internal", Outcome::Refused, false);
    for (fault, of_bind, of_call) in [
        (Fault::TimeOutBefore, Some(late), Some(late)),
        (Fault::TimeOutAfter, None, None),
        (Fault::CancelBefore, Some(canceled), Some(canceled)),
        (Fault::CancelAfter, None, None),
        (Fault::Exit, Some(exited), Some(exited)),
        (Fault::Gone, Some(no_manager), Some(gone)),
        (Fault::Refuse, Some(refused), Some(refused)),
        (Fault::Unknown, None, None),
        (Fault::Unreadable, None, None),
    ] {
        for (is_bind, expected) in [(true, of_bind), (false, of_call)] {
            let p = manager(0, &[]);
            let on = p.give(1, 5);
            let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
            let what = call(on, &p, is_bind, Vec::new());
            p.client.fault([fault]);
            match (worker.run(&what, &mut []), expected) {
                (End::Lost, None) => {}
                (end, Some(expected)) => assert_eq!(no(end), expected, "{fault:?}"),
                (end, None) => panic!("{fault:?}: {end:?}"),
            }
            // It goes on with the next one.
            assert!(matches!(
                worker.run(&bind(on, &p), &mut []),
                End::Answer { .. }
            ));
            check(&p, &[on]);
        }
    }
}

/// Three sessions come with an answer: one is a badge of the engine's own.
/// Its manager is at another node, and isn't told.
#[test]
fn whose_a_session_is() {
    let p = Plain::new(Box::new(|r, k: &Thread, w| {
        let mut gives = [None; 3];
        if r.head.method == BIND {
            w.put(&[1]).unwrap();
            let [one, two] = [10, 11].map(|i| k.slot(i));
            k.mint(k.slot(1), one, GIVEN).unwrap();
            k.mint(k.slot(1), two, GIVEN + 1).unwrap();
            // What came with the request goes back.
            let back = k.slot(12);
            k.copy(k.slot(3), back, SESSION).unwrap();
            gives = [Some(one), Some(back), Some(two)];
        }
        gives
    }));
    let on = p.give(1, 5);
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let pass = Pass {
        cap: p.client.slot(OWN),
        dup: None,
    };
    let end = worker.run(&call(on, &p, false, vec![pass]), &mut []);
    let own: Vec<_> = brought(end).iter().map(|b| b.own).collect();
    assert_eq!(own, [None, Some(OWN), None]);
    assert_eq!(called(&p), [BIND, EXPORTED, EXPORTED]);
    // The engine took none of them, and the slots are the worker's again.
    assert_eq!(
        worker.run(&What::Close { on: vec![] }, &mut []),
        End::Closed
    );
    check(&p, &[on]);
}

/// Sessions that came back: each gets a new badge, which is the manager's
/// just when the method ran.
#[test]
fn new_badges() {
    let p = manager(0, &[]);
    let [on, one] = [(1, 5), (2, 6)].map(|(i, b)| p.give(i, b));
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let dup = Pass {
        cap: one,
        dup: Some(CALLS),
    };
    let end = worker.run(&call(on, &p, false, vec![dup, dup]), &mut []);
    assert!(matches!(end, End::Answer { .. }));
    assert_eq!(called(&p), [DUP, DUP, BIND]);
    assert_eq!(*p.closed.borrow(), []);
    check(&p, &[on, one]);
    // The call never came to run.
    p.client.before(
        |op| matches!(op, Op::Call(s) if s.octets.len() > 1 && s.method() == BIND),
        || Some(Fault::TimeOutBefore),
    );
    let end = worker.run(&call(on, &p, false, vec![dup]), &mut []);
    assert_eq!(no(end).1, Outcome::Unreachable);
    assert_eq!(*p.closed.borrow(), [DUPLICATE]);
    check(&p, &[on, one]);

    // Two for a client, for as long as the engine takes to take them.
    let what = What::Dup {
        caps: vec![(one, CALLS), (one, SESSION)],
        deadline: p.node.now() + 500,
    };
    let End::Dups(all) = worker.run(&what, &mut []) else {
        panic!("no badges");
    };
    let rights = |c: &CSlot| p.client.holds(*c).unwrap().rights;
    let rights: Vec<_> = all.iter().map(rights).collect();
    assert_eq!(rights, [CALLS, SESSION]);
    let end = worker.run(&What::Close { on: all }, &mut []);
    assert_eq!(end, End::Closed);
    assert_eq!(p.closed.borrow().len(), 3);
    check(&p, &[on, one]);
}

/// Of three sessions that go, the second one's manager is gone.
#[test]
fn marks() {
    let p = manager(0, &[]);
    let all = [(1, 5), (2, 6), (3, 7)].map(|(i, b)| p.give(i, b));
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let what = What::Mark {
        caps: all.to_vec(),
        peer: PEER,
        deadline: p.node.now() + 500,
    };
    assert_eq!(worker.run(&what, &mut []), End::Marked { failed: None });
    assert_eq!(called(&p), [EXPORTED; 3]);
    p.client.fault([None, Some(Fault::Gone)]);
    let failed = Some(all[1]);
    assert_eq!(worker.run(&what, &mut []), End::Marked { failed });
    assert_eq!(called(&p), [EXPORTED; 2]);
    check(&p, &all);
}
