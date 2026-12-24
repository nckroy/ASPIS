// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time service's client against a small service on the fake kernel:
//! what an answer's trip does to it, the one session, and that every call
//! ends.

#[path = "common/service.rs"]
mod service;

use aspis_interfaces::aspis::time::v1::types::{State, u1::Date as Wire};
use aspis_session::{
    Kernel,
    testing::{Fault, Op},
};
use aspis_time::{
    Now, SECOND, Time,
    client::{Error, Failure, LONGEST_TRIP, ROUNDS, TRIES},
    leeway,
};
use idl_rt::error::Outcome;
use service::{BIND, CLOSE, COUNT, NOW, POINTS, World, truth};

/// A deadline that no test reaches unless it means to.
const LATE: u64 = 100_000;

/// The true time is within the answer.
fn holds(n: &Now) -> bool {
    (n.time.as_nanos() - truth(n.at)).unsigned_abs() <= n.uncertainty.into()
}

#[test]
fn an_answer_has_half_its_trip_added() {
    for uncertainty in [0, 5, 7 * SECOND] {
        for (before, after) in [
            (0, 0),
            (1, 0),
            (0, 1),
            (3, 4),
            (500, 500),
            (1_000, 0),
            (0, 1_000),
        ] {
            let w = World::new();
            w.script().takes = [(before, after)].into();
            w.script().uncertainty = uncertainty;
            let caller = w.caller();
            let mut t = Time::new(&caller, w.grant);
            let start = w.node.now();
            let n = t.now(LATE).unwrap();
            assert_eq!(n.at, start + before + after);
            assert_eq!(n.at, w.node.now());
            let trip = (before + after) * COUNT;
            // The service looked at its clock `before` counts in.
            let said = truth(start + before);
            assert_eq!(n.time.as_nanos(), said + i128::from(trip / 2));
            assert_eq!(n.uncertainty, uncertainty + trip - trip / 2);
            assert!(holds(&n));
            drop(t);
            w.check();
        }
    }
}

#[test]
fn an_answer_says_how_far_it_came() {
    for hops in [0, 1, u8::MAX] {
        let w = World::new();
        w.script().hops = hops;
        let caller = w.caller();
        let mut t = Time::new(&caller, w.grant);
        assert_eq!(t.now(LATE).unwrap().hops, hops);
    }
}

#[test]
fn a_huge_uncertainty_stays_the_largest() {
    let w = World::new();
    w.script().uncertainty = u64::MAX;
    w.script().takes = [(0, 9)].into();
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    assert_eq!(t.now(LATE).unwrap().uncertainty, u64::MAX);
}

#[test]
fn one_session_serves_every_call() {
    let w = World::new();
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    assert_eq!(w.called(), [], "a client that isn't used calls nobody");
    for _ in 0..5 {
        assert!(holds(&t.now(LATE).unwrap()));
    }
    assert_eq!(t.wait(LATE).map(|n| holds(&n)), Ok(true));
    assert_eq!(w.called(), [BIND, NOW, NOW, NOW, NOW, NOW, POINTS, NOW]);
    assert_eq!(w.script().groups, [["read"]]);
    assert_eq!(w.open(), 1);
    drop(t);
    assert_eq!(w.called(), [CLOSE]);
    assert_eq!(w.open(), 0);
    w.check();
}

#[test]
fn a_slow_answer_is_thrown_away() {
    let limit = LONGEST_TRIP / COUNT;
    let run = |takes: &[(u64, u64)]| {
        let w = World::new();
        w.script().takes = takes.iter().copied().collect();
        let caller = w.caller();
        let mut t = Time::new(&caller, w.grant);
        let r = t.now(LATE);
        assert!(r.is_err() || holds(&r.unwrap()));
        drop(t);
        w.check();
        let asked = w.called().iter().filter(|m| **m == NOW).count();
        (r.map(|n| n.uncertainty / COUNT), asked)
    };
    assert_eq!(run(&[(limit, 0)]), (Ok(500), 1));
    assert_eq!(run(&[(limit, 1), (0, 10)]), (Ok(5), 2));
    assert_eq!(run(&[(0, limit + 1), (limit + 1, 0), (2, 2)]), (Ok(2), 3));
    // The fourth would have been fast.
    let slow = (0, limit + 1);
    assert_eq!(run(&[slow, slow, slow, (0, 0)]), (Err(Error::Slow), 3));
    assert_eq!(TRIES, 3);
}

/// Without a time there is an error, however slow it was in coming.
#[test]
fn no_time_is_an_error_of_its_own() {
    let w = World::new();
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    for state in [State::UNSET, State::UNSYNCHRONIZED, State(200)] {
        w.script().state = Some(state);
        assert_eq!(t.now(LATE), Err(Error::NoTime(state)));
        w.script().takes = [(0, 5_000)].into();
        assert_eq!(t.now(LATE), Err(Error::NoTime(state)));
    }
    assert_eq!(w.called(), [BIND, NOW, NOW, NOW, NOW, NOW, NOW]);
    w.script().state = None;
    assert!(holds(&t.now(LATE).unwrap()));
}

#[test]
fn an_answer_that_is_no_date_is_refused() {
    let w = World::new();
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    let last = 253_402_300_799;
    for (seconds, nanos) in [
        (0, 1_000_000_000),
        (-1, 0),
        (i64::MIN, 0),
        (last + 1, 0),
        (i64::MAX, u32::MAX),
    ] {
        w.script().says = Some(Wire { seconds, nanos });
        assert_eq!(t.now(LATE), Err(Error::NotADate), "{seconds} {nanos}");
    }
    // The last date is one, until its trip takes it past the end.
    let nanos = 999_999_999;
    w.script().says = Some(Wire {
        seconds: last,
        nanos,
    });
    assert_eq!(t.now(LATE).unwrap().time.seconds(), last);
    w.script().takes = [(0, 2)].into();
    assert_eq!(t.now(LATE), Err(Error::NotADate));
}

#[test]
fn a_session_that_is_gone_is_bound_again_once() {
    let w = World::new();
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    for _ in 0..3 {
        t.now(LATE).unwrap();
        w.restart();
        w.called();
        assert!(holds(&t.now(LATE).unwrap()));
        assert_eq!(w.called(), [NOW, CLOSE, BIND, NOW]);
    }
    // One that ends again at once: one bind for each call, and no session
    // is kept.
    let ended = Failure {
        outcome: Outcome::Refused,
        error: Some("session_ended"),
    };
    w.script().ends_all = true;
    assert_eq!(t.now(LATE), Err(Error::Call(ended)));
    assert_eq!(w.called(), [NOW, CLOSE, BIND, NOW, CLOSE]);
    for _ in 0..2 {
        assert_eq!(t.now(LATE), Err(Error::Call(ended)));
        assert_eq!(w.called(), [BIND, NOW, CLOSE]);
    }
    // For `wait` too.
    assert_eq!(t.wait(LATE), Err(Error::Call(ended)));
    assert_eq!(w.called(), [BIND, POINTS, CLOSE]);
    w.script().ends_all = false;
    assert!(holds(&t.now(LATE).unwrap()));
    drop(t);
    w.check();
}

/// A restart in the middle of slow answers uses up the one bind, and the
/// slow answers still count.
#[test]
fn slow_answers_count_across_a_new_bind() {
    let w = World::new();
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    t.now(LATE).unwrap();
    w.called();
    w.script().takes = [(0, 1_001); 9].into();
    // After the second slow answer, and before the third call.
    w.restart_at(w.node.now() + 2_002);
    assert_eq!(t.now(LATE), Err(Error::Slow));
    assert_eq!(w.called(), [NOW, NOW, NOW, CLOSE, BIND, NOW]);
}

#[test]
fn a_bind_that_fails_says_why() {
    let w = World::new();
    w.script().no_binds = true;
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    let refused = Failure {
        outcome: Outcome::Refused,
        error: Some("bind_refused"),
    };
    assert_eq!(t.now(LATE), Err(Error::Bind(refused)));
    assert_eq!(t.wait(LATE), Err(Error::Bind(refused)));
    assert_eq!(w.called(), [BIND, BIND]);
    w.script().no_binds = false;
    assert!(holds(&t.now(LATE).unwrap()));
    drop(t);
    w.check();
}

/// A service that has died costs its callers their own deadline, or that of
/// the request that they serve.
#[test]
fn a_dead_service_costs_the_deadline() {
    let w = World::new();
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    t.now(LATE).unwrap();
    w.stop();
    let late = |r: Result<Now, Error>, at: u64| {
        assert!(
            matches!(r, Err(Error::Call(f)) if f.error == Some("deadline_passed")),
            "{r:?}"
        );
        assert_eq!(w.node.now(), at);
    };
    late(t.now(2_000), 2_000);
    late(t.wait(2_500), 2_500);
    let served = w.client.serve(Some(3_000));
    late(t.now(LATE), 3_000);
    drop(served);
    w.start();
    assert!(holds(&t.now(LATE).unwrap()), "it is the same session");
}

#[test]
fn a_wait_ends_when_there_is_a_time() {
    let w = World::new();
    w.script().state = Some(State::UNSET);
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    // A change that brings no time, and one that does.
    w.at(5_000, |s| s.state = Some(State::UNSYNCHRONIZED));
    w.at(9_000, |s| s.state = None);
    let n = t.wait(LATE).unwrap();
    assert_eq!(n.at, 9_000);
    assert!(holds(&n));
    assert_eq!(w.called(), [BIND, POINTS, NOW, NOW, NOW]);
    // A change between the answer and the wait isn't missed: the count is
    // read first.
    w.script().state = Some(State::UNSET);
    w.script().takes = [(0, 10)].into();
    w.at(9_005, |s| s.state = None);
    assert_eq!(t.wait(LATE).unwrap().at, 9_010);
    drop(t);
    w.check();
}

/// A service that never has a time: the wait returns at its deadline, with
/// few calls when nothing changes, and with 64 when something always does.
#[test]
fn a_wait_without_a_time_ends_at_its_deadline() {
    for (restless, calls) in [(false, 1), (true, ROUNDS as usize)] {
        let w = World::new();
        w.script().state = Some(State::UNSYNCHRONIZED);
        w.script().restless = restless;
        let caller = w.caller();
        let mut t = Time::new(&caller, w.grant);
        assert_eq!(t.wait(50_000), Err(Error::NoTime(State::UNSYNCHRONIZED)));
        assert_eq!(w.node.now(), 50_000);
        let asked = w.script().asked.clone();
        assert_eq!(asked.iter().filter(|m| **m == NOW).count(), calls);
        assert_eq!(asked.len(), calls + 2, "one bind, and one eventcount");
        // The deadline of a served request ends it as well.
        let served = w.client.serve(Some(51_000));
        assert_eq!(t.wait(LATE), Err(Error::NoTime(State::UNSYNCHRONIZED)));
        assert_eq!(w.node.now(), 51_000);
        drop(served);
        drop(t);
        w.check();
    }
    assert_eq!(ROUNDS, 64);
}

/// A service that restarts for ever, or whose eventcount goes each time,
/// gets no more rounds than that either.
#[test]
fn a_wait_is_bounded_whatever_the_service_does() {
    let w = World::new();
    w.script().state = Some(State::UNSET);
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    for n in 0..500 {
        w.restart_at(1_001 + 10 * n);
    }
    assert_eq!(t.wait(50_000), Err(Error::NoTime(State::UNSET)));
    assert_eq!(w.node.now(), 50_000);
    let asked = w.script().asked.clone();
    let of = |m: u16| asked.iter().filter(|a| **a == m).count();
    assert_eq!(of(NOW), 64);
    assert_eq!((of(BIND), of(POINTS)), (64, 64));
    drop(t);
    w.check();
}

#[test]
fn a_wait_outlives_a_restart_of_the_service() {
    let w = World::new();
    w.script().state = Some(State::UNSET);
    let caller = w.caller();
    let mut t = Time::new(&caller, w.grant);
    w.restart_at(4_000);
    w.at(6_000, |s| s.state = None);
    assert_eq!(t.wait(LATE).unwrap().at, 6_000);
    let again = [BIND, POINTS, NOW, CLOSE, BIND, POINTS, NOW, NOW];
    assert_eq!(w.called(), again);
    // One that happened between two waits.
    w.script().state = Some(State::UNSET);
    w.restart();
    w.at(8_000, |s| s.state = None);
    assert_eq!(t.wait(LATE).unwrap().at, 8_000);
    // One during the answer: `now` binds again, and the next round asks for
    // the new run's eventcount.
    w.script().state = Some(State::UNSET);
    w.called();
    w.restart_at(8_000);
    w.at(9_000, |s| s.state = None);
    assert_eq!(t.wait(LATE).unwrap().at, 9_000);
    // The eventcount alone.
    w.script().state = Some(State::UNSET);
    w.lose_changed();
    w.at(9_500, |s| s.state = None);
    assert_eq!(t.wait(LATE).unwrap().at, 9_500);
    drop(t);
    w.check();
}

#[test]
fn a_canceled_wait_says_so() {
    for restless in [false, true] {
        let w = World::new();
        w.script().state = Some(State::UNSET);
        w.script().restless = restless;
        let caller = w.caller();
        let mut t = Time::new(&caller, w.grant);
        let k = w.client.clone();
        w.node.at(3_000, move || k.cancel());
        assert_eq!(t.wait(LATE), Err(Error::Canceled));
        assert_eq!(w.node.now(), 3_000);
        drop(t);
        w.check();
    }
}

/// Whatever fails in a call or a wait, no slot is lost, nothing goes on for
/// ever, and the client works again afterwards.
#[test]
fn a_failure_anywhere_leaves_no_slot() {
    let run = |fault: Option<(usize, Fault)>| {
        let w = World::new();
        w.script().state = Some(State::UNSET);
        w.at(3_000, |s| s.state = None);
        w.client.take_ops();
        if let Some((n, f)) = fault {
            w.client.fault_at(n, f);
        }
        let caller = w.caller();
        let mut t = Time::new(&caller, w.grant);
        let _ = t.wait(5_000);
        let _ = t.now(5_100);
        let ops = w.client.take_ops();
        // By now there is a time, wherever the failure was.
        w.node.pass(5_200);
        assert!(holds(&t.now(LATE).unwrap()));
        drop(t);
        w.check();
        ops
    };
    let mut tried = 0;
    for (n, op) in run(None).iter().enumerate() {
        let faults = match op {
            // One that fails loses its slot (aspis-session, tests/space.rs).
            Op::Delete(_) => continue,
            Op::Call(_) | Op::Wait { .. } => &Fault::ALL[..],
            _ => &[Fault::Refuse],
        };
        for f in faults {
            println!("operation {n}, {op:?}: {f:?}");
            run(Some((n, *f)));
            tried += 1;
        }
    }
    assert!(tried > 40, "{tried}");
}

#[test]
fn a_leeway_is_from_5_to_60_seconds() {
    for (uncertainty, want) in [
        (0, 5),
        (5 * SECOND - 1, 5),
        (5 * SECOND, 5),
        (7 * SECOND, 7),
        (60 * SECOND, 60),
        (60 * SECOND + 1, 60),
        (u64::MAX, 60),
    ] {
        assert_eq!(leeway(uncertainty), want * SECOND);
    }
    assert_eq!(leeway(5 * SECOND + 1), 5 * SECOND + 1);
}
