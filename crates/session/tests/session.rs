// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client's handle: who closes a badge, and when (docs/design/
//! call-language.md, "Sessions, badges and proxies").

mod common;

use aspis_session::{
    Kernel, Session, Until,
    testing::{Fault, Op, Thread},
};
use common::{
    CLOSE, DUP, GIVE, Mode, READY, RUN, TAKE, World, call, is_eventcount, leave, methods,
};
use idl_rt::{
    cap::CapArg,
    channel::{CallOptions, CapOps, Channel, Deadline, Received},
    error::{Outcome, RpcError},
};

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

#[test]
fn a_dropped_session_closes_its_badge_once() {
    let w = World::new();
    let s = w.session();
    let at = s.cap().address;
    drop(s);
    let ops = w.client.take_ops();
    // The close, then the capability.
    assert!(matches!(&ops[..], [Op::Call(c), Op::Delete(d)]
        if c.method() == CLOSE && c.on == at && *d == at));
    assert_eq!(w.open(), 0);
    w.done();
}

#[test]
fn a_borrowed_session_stays_open() {
    let mut w = World::new();
    let cap = w.fixed(1);
    let mut s: Session<'_, Thread> = Session::borrowed(&w.caller(), cap, 0);
    call(&mut s, RUN, &NOW, 0, &[]).unwrap();
    // What an answer brought is closed all the same.
    leave(&mut s, GIVE, 1);
    drop(s);
    let sent = w.sent();
    assert_eq!(methods(&sent), [RUN, GIVE, CLOSE]);
    assert_ne!(sent[2].on, cap.address);
    assert!(w.client.holds(cap).is_some());
    assert_eq!(w.open(), 1);
    w.done();
}

/// What a call and its answer said is gone from the session, and what came
/// with the answer is closed as always.
#[test]
fn a_session_clears_its_messages() {
    let w = World::new();
    let mut s = w.session();
    leave(&mut s, GIVE, 1);
    let said = |s: &Session<'_, Thread>| match s.received() {
        Received::Reply { body, .. } => body.to_vec(),
        r => panic!("{r:?}"),
    };
    assert!(said(&s).iter().any(|octet| *octet != 0));
    s.clear_messages();
    assert!(said(&s).is_empty());
    // It is as good as before.
    call(&mut s, RUN, &NOW, 0, &[]).unwrap();
    drop(s);
    assert_eq!(methods(&w.sent()), [GIVE, CLOSE, RUN, CLOSE]);
    assert_eq!(w.open(), 0);
    w.done();
}

/// The thread that shuts the node down can wait for no other thread and for
/// no server but the one that it asks (C72). So it deletes what an answer
/// brings, and neither looks at it, which takes a lock of the process's, nor
/// closes it, which is a call to a server that the answer chose.
#[test]
fn a_session_that_takes_nothing_deletes_what_comes() {
    let mut w = World::new();
    let cap = w.fixed(1);
    let mut s: Session<'_, Thread> = Session::borrowed(&w.caller(), cap, 0);
    s.take_nothing();
    leave(&mut s, GIVE, 3);
    // A later call finds nothing to close either.
    leave(&mut s, GIVE, 1);
    w.client.take_ops();
    let from = w.node.now();
    drop(s);
    let ops = w.client.take_ops();
    assert!(matches!(ops[..], [Op::Delete(_)]), "{ops:?}");
    assert_eq!(w.node.now(), from, "it took no time");
    // They stay open until their session ends.
    assert_eq!(w.open(), 5);
    w.done();
}

#[test]
fn a_session_given_up_stays_open() {
    let w = World::new();
    let cap = w.session().into_cap();
    assert_eq!(w.client.take_ops(), []);
    assert_eq!((w.badge(cap), w.open()), (1, 1));
    // Moved to a server, it is the server's to close.
    let mut s = w.session();
    call(&mut s, TAKE, &NOW, 0, &[CapArg::Move(cap)]).unwrap();
    assert_eq!(w.client.holds(cap), None);
    drop(s);
    assert_eq!(methods(&w.sent()), [TAKE, CLOSE]);
    assert_eq!(w.open(), 0);
    w.done();
}

#[test]
fn a_close_that_fails_leaves_no_capability_or_keeps_it() {
    for (f, kept) in [
        // There is nothing to keep.
        (Fault::Gone, (0, 1)),
        (Fault::TimeOutBefore, (1, 1)),
        // This server closed the badge, but took no capability back.
        (Fault::CancelAfter, (1, 0)),
        // A passive server's guardian ended the call, or the server is gone.
        (Fault::Exit, (1, 0)),
    ] {
        let w = World::new();
        let s = w.session();
        w.client.fault([f]);
        drop(s);
        assert_eq!((w.space.unclosed(), w.open()), kept);
        w.done();
    }
}

/// The owner of a badge that a handle only borrowed has it closed when it is
/// done with it, learns whether it is, and may ask again.
#[test]
fn a_borrowed_session_is_closed_when_its_owner_says_so() {
    let w = World::new();
    let cap = w.session().into_cap();
    let mut s: Session<'_, Thread> = Session::borrowed(&w.caller(), cap, 0);
    for f in [Fault::TimeOutBefore, Fault::CancelBefore] {
        w.client.fault([f]);
        assert!(!s.close_now());
        assert_eq!(w.open(), 1);
    }
    assert!(s.close_now());
    assert_eq!(w.open(), 0);
    drop(s);
    assert_eq!(methods(&w.sent()), [CLOSE; 3]);
    let caller = w.caller();
    caller.space.discard(&caller.kernel, cap);
    w.done();
}

/// A badge made for a call that was refused is closed before the session's
/// capability goes.
#[test]
fn what_a_refused_call_was_to_give_is_closed_with_the_session() {
    let mut w = World::new();
    let shared = w.fixed(1);
    let mut s = w.session();
    w.client.fault([None, Some(Fault::CancelBefore)]);
    call(&mut s, TAKE, &NOW, 0, &[CapArg::Share(&shared)]).unwrap_err();
    assert_eq!(w.open(), 3);
    drop(s);
    let m = methods(&w.sent());
    assert_eq!(m, [DUP, TAKE, CLOSE, CLOSE]);
    assert_eq!(w.open(), 1);
    w.done();
}

/// Two deadlines bound a call: its own, and that of the request which the
/// thread serves. Closes have a time of their own.
#[test]
fn a_served_requests_deadline_bounds_calls_and_not_closes() {
    let w = World::new();
    let mut s = w.session();
    let served = w.client.serve(Some(1_600));
    for (until, limit) in [
        (Until::Never, 1_600),
        (Until::At(1_500), 1_500),
        (Until::At(1_700), 1_600),
    ] {
        call(&mut s, RUN, &CallOptions::new(until.deadline()), 0, &[]).unwrap();
        assert_eq!(w.sent()[0].deadline, Some(limit));
    }
    w.node.pass(700);
    let never = CallOptions::new(Until::Never.deadline());
    let e = call(&mut s, RUN, &never, 0, &[]).unwrap_err();
    e.is("deadline_passed", Outcome::Unreachable);
    drop(s);
    assert_eq!(w.sent()[0].deadline, Some(2_700));
    drop(served);
    assert_eq!(w.open(), 0);
    w.done();
}

#[test]
fn a_readiness_eventcount_is_the_callers() {
    let w = World::new();
    let mut s = w.session();
    let ec = s.stream_ready(1, Deadline::Inherit).unwrap();
    assert!(is_eventcount(&w.client, ec));
    // It ends at its own deadline, or at that of the request that the thread
    // serves when that is earlier or it has none.
    w.stop();
    for (own, served, end) in [
        (Deadline::At(1_200), None, 1_200),
        (Deadline::At(1_300), Some(1_900), 1_300),
        (Deadline::At(1_900), Some(1_400), 1_400),
        (Deadline::Inherit, Some(1_500), 1_500),
    ] {
        let serving = w.client.serve(served);
        let e = s.stream_ready(1, own).unwrap_err();
        assert!(matches!(e.error, RpcError::DeadlinePassed(_)));
        assert_eq!(w.node.now(), end);
        drop(serving);
    }
    assert_eq!(methods(&w.sent()), [READY; 5]);
    w.start();
    s.delete(ec);
    drop(s);
    w.done();
}

#[test]
fn a_dup_is_another_badge() {
    let w = World::new();
    let mut s = w.session();
    let cap = *s.cap();
    let other = s.dup(&cap, Deadline::At(5_000)).unwrap();
    assert_ne!(w.badge(cap), w.badge(other));
    let t: Session<'_, Thread> = Session::new(&w.caller(), other, 0);
    drop(s);
    assert_eq!(w.open(), 1);
    drop(t);
    assert_eq!(w.open(), 0);
    w.done();
}

#[test]
fn an_error_reply_closes_nothing() {
    let w = World::new();
    let mut s = w.session();
    let overloaded = RpcError::Overloaded(idl_rt::rpc::v1::errors::detail::Overloaded {
        unknown_: common::u(),
    });
    let octets = common::error(RUN, Outcome::Refused, &overloaded, None);
    w.mode(Mode::Say(octets));
    let e = call(&mut s, RUN, &NOW, 0, &[]).unwrap_err();
    e.is("overloaded", Outcome::Refused);
    w.mode(Mode::Answer);
    call(&mut s, RUN, &NOW, 0, &[]).unwrap();
    drop(s);
    assert_eq!(methods(&w.sent()), [RUN, RUN, CLOSE]);
    w.done();
}
