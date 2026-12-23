// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One worker of the network server and one manager, a job at a time (C29).
//! Whatever comes of a job, no slot is lost and no session is left open.

#[path = "../../session/tests/common/plain.rs"]
mod plain;

use aspis_call::{header::RequestId, testing::net};
use aspis_rpc::calls::{Body, End, What};
use aspis_rpc::threads::Worker;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    testing::{Fault, Thread},
};
use idl_rt::error::Outcome;
use plain::{CLOSE, Plain};

const BIND: u16 = 1;
const EXPORTED: u16 = 0xFF09;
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
            _ => {}
        }
        gives
    }))
}

fn bind(on: CSlot, p: &Plain) -> What<CSlot> {
    let deadline = p.node.now() + 500;
    What::Call {
        on,
        message: net::request(BIND, RequestId([3; 16]), deadline, &[]),
        body: None,
        deadline,
        bind: Some(PEER),
    }
}

fn no(end: End<CSlot>) -> (&'static str, Outcome, bool) {
    match end {
        End::Error {
            outcome,
            error,
            ended,
        } => (error.name().unwrap(), outcome, ended),
        end => panic!("{end:?}"),
    }
}

#[test]
fn a_session_is_marked_before_anybody_has_it() {
    let p = manager(1, &[]);
    let on = p.give(1, 5);
    let mut worker = Worker::new(p.caller(), p.client.copier(2));
    let End::Answer { body, session, .. } = worker.run(&bind(on, &p), &mut []) else {
        panic!("no answer");
    };
    assert_eq!(body, Body::Short(vec![1, 2, 3]));
    let session = session.unwrap();
    assert_eq!(p.client.holds(session).unwrap().badge, GIVEN);
    assert_eq!(p.called(), [BIND, EXPORTED]);
    // The engine takes it. Then it is no business of the worker's.
    let taken = p.client.slot(2);
    p.client.move_to(session, taken).unwrap();
    assert_eq!(worker.run(&What::Close { on: taken }, &mut []), End::Closed);
    assert_eq!(*p.closed.borrow(), [GIVEN]);
    let has = [on, taken];
    p.check(&has);

    // It has no room for this one, and gives it back.
    let End::Answer { session, .. } = worker.run(&bind(on, &p), &mut []) else {
        panic!("no answer");
    };
    let on = session.unwrap();
    assert_eq!(worker.run(&What::Close { on }, &mut []), End::Closed);
    assert_eq!(p.closed.borrow().len(), 2);
    p.check(&has);
}

#[test]
fn a_session_that_does_not_go_is_closed() {
    // Its manager can't be told, or it gives more than one, or none.
    for (sessions, exported, calls) in [
        (1, &[1][..], &[BIND, EXPORTED, CLOSE][..]),
        (2, &[], &[BIND, CLOSE, CLOSE]),
    ] {
        let p = manager(sessions, exported);
        let on = p.give(1, 5);
        let mut worker = Worker::new(p.caller(), p.client.copier(2));
        let end = worker.run(&bind(on, &p), &mut []);
        let failed = ("capability_not_remotable", Outcome::Failed, false);
        assert_eq!(no(end), failed);
        assert_eq!(p.called(), calls);
        assert_eq!(p.closed.borrow().len(), sessions);
        p.check(&[on]);
    }
    let p = manager(0, &[]);
    let on = p.give(1, 5);
    let mut worker = Worker::new(p.caller(), p.client.copier(2));
    let end = worker.run(&bind(on, &p), &mut []);
    assert!(matches!(end, End::Answer { session: None, .. }));
    p.check(&[on]);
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
            let mut worker = Worker::new(p.caller(), p.client.copier(2));
            let mut what = bind(on, &p);
            if let What::Call { bind, .. } = &mut what
                && !is_bind
            {
                *bind = None;
            }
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
            p.check(&[on]);
        }
    }
}
