// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client's calls over the kernel (ADR 0066, rule 4; ADR 0071, rules 1, 5
//! and 6): which ID and capabilities each message has, what a timeout sends,
//! how long closes may take, and what is left after a failure anywhere.

mod common;

use aspis_call::{
    client::{ClientChannel, Transport},
    header::{Answer, Cancel, Info, ResponseHead},
    spill::SpillRef,
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel, Session, Wire,
    testing::{self, Fault, Op, Thread},
};
use common::{
    Badge, CLOSE, DUP, END, Failed, GIVE, Gave, Mode, NOTE, OBJECT, READ, READY, RUN, TAKE, World,
    call, can_send, error, leave, methods, u,
};
use idl_rt::{
    cap::CapArg,
    channel::{CallOptions, CapOps, CapsOut, Channel, Deadline, Sent},
    error::{Outcome, RpcError},
    rpc::v1::errors::detail,
    wire::Writer,
};

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

fn at(count: u64) -> CallOptions {
    CallOptions::new(Deadline::At(count))
}

fn run(s: &mut Session<'_, Thread>, o: &CallOptions) -> Result<Gave, Failed> {
    call(s, RUN, o, 0, &[])
}

/// The requests that the client sent since the last time, without the cancels.
fn asked(w: &World) -> Vec<testing::Sent> {
    let mut all = w.sent();
    all.retain(|s| s.octets.len() > Cancel::LEN);
    all
}

// ---- One request, one ID ----------------------------------------------------

#[test]
fn a_timeout_after_delivery_sends_one_cancel() {
    for (f, name) in [
        (Fault::TimeOutAfter, "deadline_passed"),
        (Fault::CancelAfter, "canceled"),
    ] {
        let w = World::new();
        let mut s = w.session();
        w.client.fault([f]);
        let e = run(&mut s, &at(5_000)).unwrap_err();
        e.is(name, Outcome::Indeterminate);
        let sent = w.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].octets.len(), Cancel::LEN);
        assert_eq!((Cancel::LEN, sent[1].on), (24, sent[0].on));
        assert_eq!(w.look().cancels, [sent[0].id()]);
        assert!(w.client.take_ops().is_empty());
        drop(s);
        w.done();
    }
    // Not delivered, so there is nothing to cancel.
    for f in [Fault::TimeOutBefore, Fault::CancelBefore] {
        let w = World::new();
        let mut s = w.session();
        w.client.fault([f]);
        let e = run(&mut s, &at(5_000)).unwrap_err();
        assert_eq!(e.outcome, Outcome::Unreachable);
        assert_eq!((w.sent().len(), w.runs()), (1, 0));
    }
}

/// A call that its server never answers ends at its deadline.
#[test]
fn a_server_that_never_answers_costs_a_deadline() {
    let w = World::new();
    let mut s = w.session();
    w.mode(Mode::Silent);
    let e = run(&mut s, &at(1_500)).unwrap_err();
    e.is("deadline_passed", Outcome::Indeterminate);
    assert_eq!((w.node.now(), w.look().cancels.len()), (1_500, 1));
    w.stop();
    let e = run(&mut s, &at(1_700)).unwrap_err();
    e.is("deadline_passed", Outcome::Unreachable);
    assert_eq!(w.node.now(), 1_700);
}

fn again(sent: Option<Sent>) -> CallOptions {
    CallOptions::again(sent.expect("it can be sent again"))
}

#[test]
fn a_retry_repeats_the_id_and_the_capabilities() {
    let mut w = World::new();
    let shared = w.fixed(1);
    let (moved, memory) = (w.cap(), w.memory(3));
    let mut s = w.session();
    let args = [CapArg::Move(moved), CapArg::Share(&shared)];
    // The dup goes well, and the call doesn't.
    w.client.fault([None, Some(Fault::CancelBefore)]);
    let e = call(&mut s, TAKE, &at(9_000), 0, &args).unwrap_err();
    e.is("canceled", Outcome::Unreachable);
    w.client.fault([Fault::CancelAfter]);
    let e = call(&mut s, TAKE, &again(e.sent), 0, &args).unwrap_err();
    e.is("canceled", Outcome::Indeterminate);
    let got = call(&mut s, TAKE, &again(e.sent), 0, &args).unwrap();
    assert_eq!((got.runs, w.runs()), (1, 1));
    let sent = w.sent();
    assert_eq!(methods(&sent), [DUP, TAKE, TAKE, TAKE, TAKE]);
    let takes: Vec<_> = sent[1..].iter().filter(|s| s.octets.len() > 24).collect();
    assert_eq!(takes.len(), 3);
    for t in &takes {
        assert_eq!(t.octets, takes[0].octets);
        assert_eq!((&t.caps, t.deadline), (&takes[0].caps, Some(9_000)));
        assert_eq!(t.caps.len(), 2);
    }
    // The server has both badges, and closed them. The channel deleted what
    // it sent. The shared one is whose it was.
    assert!(w.client.holds(shared).is_some() && w.client.holds(moved).is_none());

    // A kernel object's copy too, with the declared right alone.
    w.client.fault([Fault::CancelAfter]);
    let args = [CapArg::Share(&memory)];
    let e = call(&mut s, READ, &NOW, 0, &args).unwrap_err();
    let got = call(&mut s, READ, &again(e.sent), 0, &args).unwrap();
    let sent = w.sent();
    assert_eq!((got.runs, &sent[0].caps), (1, &sent[2].caps));
    assert_eq!(sent[0].id(), sent[2].id());
    drop(s);
    assert_eq!(w.open(), 1);
    w.done();
}

#[test]
fn a_retry_after_the_deadline_asks_nothing() {
    let w = World::new();
    let mut s = w.session();
    w.client.fault([Fault::TimeOutAfter]);
    let e = run(&mut s, &at(1_400)).unwrap_err();
    assert_eq!(w.node.now(), 1_400);
    w.client.take_ops();
    let e = run(&mut s, &again(e.sent)).unwrap_err();
    // The first send of it may have run, and did.
    e.is("deadline_passed", Outcome::Indeterminate);
    assert_eq!(w.client.take_ops(), []);
    assert_eq!(w.runs(), 1);
    drop(s);
    w.done();
}

#[test]
fn a_server_that_exits_is_asked_again() {
    let w = World::new();
    let mut s = w.session();
    w.client.fault([Fault::Exit]);
    assert_eq!(run(&mut s, &NOW).unwrap().runs, 1);
    let sent = w.sent();
    assert_eq!((sent.len(), sent[0].id()), (2, sent[1].id()));
    // The second has the kernel's window, though its caller set no deadline.
    assert_eq!((sent[0].deadline, sent[1].deadline), (None, Some(56_000)));
}

/// The kernel gave the answer, so the server has forgotten it. Were the same
/// ID sent again, the method would run again.
#[test]
fn an_answer_that_cant_be_read_is_never_asked_for_again() {
    for method in [RUN, GIVE, OBJECT] {
        let w = World::new();
        let mut s = w.session();
        w.client.fault([Fault::Unreadable]);
        let e = call(&mut s, method, &NOW, 3, &[]).unwrap_err();
        e.is("malformed", Outcome::Indeterminate);
        // The caller can't send it again either.
        assert_eq!(e.sent, None);
        assert_eq!((methods(&w.sent()), w.runs()), (vec![method], 1));
        // What came with it is gone, though nobody knows what it was.
        assert_eq!(w.client.full(), [s.cap().address]);
        assert_eq!(run(&mut s, &NOW).unwrap().runs, 1);
        drop(s);
        w.done();
    }
}

#[test]
fn a_status_nobody_knows_promises_nothing() {
    let w = World::new();
    let mut s = w.session();
    w.client.fault([Fault::Unknown]);
    let e = call(&mut s, GIVE, &NOW, 3, &[]).unwrap_err();
    e.is("internal", Outcome::Indeterminate);
    assert_eq!(w.sent().len(), 1);
    drop(s);
    w.done();
}

// ---- Bodies too long for a message ------------------------------------------

#[test]
fn a_long_request_is_refused() {
    let w = World::new();
    let mut s: Session<'_, Thread, 4096> = Session::new(&w.caller(), w.cap(), 0);
    for (len, fits) in [(928, true), (929, false), (2_000, false)] {
        let mut body = |w: &mut Writer<'_>| w.put(&vec![1; len]);
        let r = s.call(RUN, &NOW, &mut body, CapsOut::default());
        assert_eq!(r.is_ok(), fits, "{len}");
        if let Err(u) = r {
            assert_eq!(u.error.error.name(), Some("too_large"));
            assert_eq!((u.error.outcome, u.sent), (Outcome::Refused, None));
        }
    }
    assert_eq!(w.sent().len(), 1);
    drop(s);
    w.done();
}

#[test]
fn a_long_answer_is_unusable() {
    let w = World::new();
    let mut s = w.session();
    let mut buf = [0; 64];
    let mut out = Writer::new(&mut buf);
    let head = ResponseHead {
        answer: Answer::Reply { stream: false },
        info: Info::NONE,
        method: RUN,
    };
    let at = SpillRef {
        offset: 0,
        length: 2_000,
    };
    head.encode(&mut out, Some(&at)).unwrap();
    let n = out.len();
    w.mode(Mode::Say(buf[..n].to_vec()));
    let e = run(&mut s, &NOW).unwrap_err();
    e.is("malformed", Outcome::Indeterminate);
    assert_eq!(w.sent().len(), 1);
}

// ---- Deadlines, and the time of closes --------------------------------------

#[test]
fn a_call_stops_at_the_count_it_may_not_pass() {
    let w = World::new();
    let mut s = w.session();
    w.mode(Mode::Silent);
    let e = run(&mut s, &at(1_300)).unwrap_err();
    e.is("deadline_passed", Outcome::Indeterminate);
    assert_eq!(w.node.now(), 1_300);
    let sent = w.sent();
    assert_eq!(sent[0].deadline, Some(1_300));
    let header = u64::from_be_bytes(sent[0].octets[8..16].try_into().unwrap());
    assert_eq!(header, 1_300, "the header says the same");
    // Passed: nothing is sent, but closes.
    w.mode(Mode::Answer);
    let served = w.client.serve(Some(1_300));
    for o in [at(1_300), NOW] {
        let e = run(&mut s, &o).unwrap_err();
        e.is("deadline_passed", Outcome::Unreachable);
    }
    assert_eq!(w.sent(), []);
    s.stream_close(3);
    assert_eq!(w.look().ended, [3]);
    drop(served);
    // The earlier of the two holds.
    let served = w.client.serve(Some(1_900));
    run(&mut s, &at(1_600)).unwrap();
    run(&mut s, &at(2_600)).unwrap();
    drop(served);
    run(&mut s, &at(2_600)).unwrap();
    let d: Vec<_> = w.sent().iter().map(|s| s.deadline).collect();
    assert_eq!(d[1..], [Some(1_600), Some(1_900), Some(2_600)]);
    drop(s);
    assert_eq!(w.open(), 0);
    w.done();
}

/// A server that asks for the call again later is not waited for past it.
#[test]
fn a_call_isnt_sent_again_past_the_count_it_may_not_pass() {
    let busy = RpcError::Overloaded(detail::Overloaded { unknown_: u() });
    let octets = error(READY, Outcome::Refused, &busy, Some(400_000_000));
    let w = World::new();
    let mut s = w.session();
    w.mode(Mode::Say(octets));
    let e = s.stream_ready(3, Deadline::At(1_300)).unwrap_err();
    assert_eq!(e.error.name(), Some("overloaded"));
    assert_eq!((w.sent().len(), w.node.now()), (1, 1_000));
    // With the time for it, it is.
    s.stream_ready(3, Deadline::At(9_000)).unwrap_err();
    assert!(w.sent().len() > 1);
    assert!(w.node.now() >= 1_400);
    w.mode(Mode::Answer);
    drop(s);
    w.done();
}

/// Closes of one operation share a second, however many there are.
#[test]
fn a_drops_closes_take_a_second_in_all() {
    // Four badges, three of which nobody took, and a close takes 500.
    let w = World::new();
    let mut s = w.session();
    leave(&mut s, GIVE, 3);
    w.sent();
    w.server.borrow_mut().close_takes = 500;
    let from = w.node.now();
    drop(s);
    assert_eq!(w.node.now(), from + 1_000);
    let closes = asked(&w);
    // The first had a quarter, and the next a third of the 500 that the first
    // left. (The fake tells a caller of its deadline once the turn ends.)
    // Then the time is over, and the other two are never sent.
    let ends: Vec<_> = closes.iter().map(|s| s.deadline).collect();
    assert_eq!(ends, [Some(from + 250), Some(from + 500 + 166)]);
    assert_eq!(w.open(), 2);
    w.done();

    // Each that takes less than its share leaves the rest to the others.
    let w = World::new();
    let mut s = w.session();
    leave(&mut s, GIVE, 3);
    w.sent();
    w.server.borrow_mut().close_takes = 240;
    let from = w.node.now();
    drop(s);
    assert_eq!((w.node.now(), w.open()), (from + 960, 0));
    assert_eq!(methods(&w.sent()), [CLOSE; 4]);
    w.done();

    // A server that receives nothing holds a drop up as long.
    let w = World::new();
    let mut s = w.session();
    leave(&mut s, GIVE, 3);
    w.stop();
    w.sent();
    let from = w.node.now();
    drop(s);
    assert_eq!(w.node.now(), from + 1_000);
    let ends: Vec<_> = w.sent().iter().map(|s| s.deadline).collect();
    let quarters = [250, 500, 750, 1_000].map(|q| Some(from + q));
    assert_eq!((ends, w.open()), (quarters.to_vec(), 4));
    w.done();
}

#[test]
fn a_call_after_an_untaken_answer_waits_a_second_at_most() {
    let w = World::new();
    let mut s = w.session();
    leave(&mut s, GIVE, 3);
    w.sent();
    w.server.borrow_mut().close_takes = 500;
    let from = w.node.now();
    run(&mut s, &NOW).unwrap();
    assert_eq!(w.node.now(), from + 1_000);
    // Two were sent, and then the time was over. The third wasn't.
    assert_eq!(methods(&asked(&w)), [CLOSE, CLOSE, RUN]);
    assert_eq!(w.open(), 2);
    // The next call tries the two again, and makes the third close. The one
    // after it has nothing left to close.
    w.server.borrow_mut().close_takes = 0;
    run(&mut s, &NOW).unwrap();
    assert_eq!(methods(&w.sent()), [CLOSE, CLOSE, CLOSE, RUN]);
    assert_eq!(w.open(), 1);
    run(&mut s, &NOW).unwrap();
    assert_eq!(methods(&w.sent()), [RUN]);

    // A call whose own deadline the closes used up isn't sent.
    leave(&mut s, GIVE, 1);
    w.server.borrow_mut().close_takes = 500;
    w.sent();
    let e = run(&mut s, &at(w.node.now() + 500)).unwrap_err();
    e.is("deadline_passed", Outcome::Unreachable);
    assert_eq!(methods(&w.sent()), [CLOSE]);
    drop(s);
    w.done();
}

#[test]
fn a_transport_serves_the_core_alone() {
    // Without a `Session`: the rule for closes is the channel's own.
    let w = World::new();
    let cap = w.cap();
    let mut c: ClientChannel<Wire<'_, Thread>, 960> =
        ClientChannel::new(Wire::new(&w.caller()), cap, 0, common::T);
    leave(&mut c, GIVE, 2);
    w.server.borrow_mut().close_takes = 300;
    let from = w.node.now();
    c.session_close();
    assert_eq!((w.node.now(), w.open()), (from + 900, 0));
    assert!(!c.transport().map_spilled(
        0,
        &SpillRef {
            offset: 0,
            length: 1
        }
    ));
    assert_eq!(c.transport().spilled(), []);
    drop(c);
    w.space.discard(&w.client, cap);
    w.done();
}

/// The server answers no close. The next call starts within a second, with
/// four closes kept and three badges that nobody took, and so does every one
/// after it.
#[test]
fn closes_that_nobody_answers_hold_a_call_up_for_a_second() {
    let w = World::new();
    let mut s = w.session();
    let kept = [(); 4].map(|()| w.cap());
    w.server.borrow_mut().stuck = kept.map(|c| w.badge(c)).to_vec();
    can_send(false);
    kept.into_iter().for_each(|c| s.close(c));
    can_send(true);
    let from = w.node.now();
    leave(&mut s, GIVE, 3);
    assert_eq!(w.node.now(), from + 1_000);
    let given: Vec<u64> = (w.look().badges.keys().copied())
        .filter(|b| *b != w.badge(*s.cap()) && !w.look().stuck.contains(b))
        .collect();
    assert_eq!(given.len(), 3);
    w.server.borrow_mut().stuck.extend(given);
    w.sent();
    // The second try of four and the first of three, then the second of
    // those, and then none.
    for (n, takes) in [(7, 1_000), (3, 1_000), (0, 0), (0, 0)] {
        let from = w.node.now();
        run(&mut s, &NOW).unwrap();
        assert_eq!(w.node.now() - from, takes);
        let sent = asked(&w);
        assert_eq!(methods(&sent), [vec![CLOSE; n], vec![RUN]].concat());
        assert!(sent[n].deadline.is_none(), "the call's own");
    }
    drop(s);
    assert_eq!(w.open(), 7);
    w.done();
}

/// One badge's server hangs, wherever it is among them, and every other badge
/// is closed in the same operation.
#[test]
fn a_badge_that_hangs_costs_the_others_nothing() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum End {
        Call,
        /// The session's own close, and then its channel's drop.
        Close,
        /// The drop of a session that is somebody else's.
        Drop,
    }
    for end in [End::Call, End::Close, End::Drop] {
        // The one that was kept, the three that nobody took, and the
        // session's own.
        for place in 0..4 + usize::from(end == End::Close) {
            let mut w = World::new();
            let on = w.fixed(1);
            let mut s = match end {
                End::Drop => Session::borrowed(&w.caller(), on, 0),
                _ => w.session(),
            };
            let kept = w.cap();
            let mut all = vec![w.badge(kept)];
            can_send(false);
            s.close(kept);
            can_send(true);
            // It fails before the call that brings the three.
            let before = w.look().badges.len() as u64;
            w.server.borrow_mut().stuck = all.clone();
            leave(&mut s, GIVE, 3);
            all.extend((1..=3).map(|n| before + n));
            all.push(w.badge(*s.cap()));
            w.server.borrow_mut().stuck = vec![all[place]];
            w.sent();
            let (from, open) = (w.node.now(), w.open());
            let mut s = Some(s);
            match (&mut s, end) {
                (Some(s), End::Call) => drop(run(s, &NOW).unwrap()),
                _ => s = None,
            }
            let what = format!("{end:?}, {place}");
            let took = w.node.now() - from;
            assert!((1..=1_000).contains(&took), "{what}: {took}");
            let n = 4 + usize::from(end == End::Close);
            let sent = asked(&w);
            let closes = sent.iter().filter(|s| s.method() == CLOSE).count();
            assert_eq!(closes, n, "{what}: each once");
            for (i, b) in all.iter().enumerate().take(n) {
                let open = w.look().badges[b] == Badge::Open;
                assert_eq!(open, i == place, "{what}: {i}");
            }
            assert_eq!(w.open(), open - (n - 1), "{what}");
            drop(s);
            w.done();
        }
    }
}

// ---- A failure anywhere -----------------------------------------------------

/// Gives a session away in a call. The caller has it still when nothing of
/// the call ran.
fn give(s: &mut Session<'_, Thread>, c: CSlot, shared: &CSlot) {
    let args = [CapArg::Move(c), CapArg::Share(shared)];
    if let Err(e) = call(s, TAKE, &NOW, 0, &args)
        && matches!(e.outcome, Outcome::Refused | Outcome::Unreachable)
        && !e.sent.is_some_and(|s| s.may_have_run)
    {
        s.close(c);
    }
}

/// Everything that a client does, going on after each failure.
fn everything(w: &World, shared: &CSlot, memory: &CSlot) {
    let mut s = w.session();
    let _ = run(&mut s, &at(20_000));
    if let Ok(g) = call(&mut s, GIVE, &NOW, 2, &[]) {
        s.close(g.caps[0]);
        give(&mut s, g.caps[1], shared);
    }
    let _ = call(&mut s, READ, &NOW, 0, &[CapArg::Share(memory)]);
    if let Ok(g) = call(&mut s, OBJECT, &NOW, 0, &[]) {
        s.delete(g.caps[0]);
    }
    let mut body = |w: &mut Writer<'_>| w.put(&[3, 0]);
    let _ = s.call(GIVE, &NOW, &mut body, CapsOut::default());
    let _ = call(&mut s, NOTE, &NOW, 0, &[CapArg::Share(shared)]);
    if let Ok(ec) = s.stream_ready(1, Deadline::Inherit) {
        s.delete(ec);
    }
    s.stream_close(1);
    if let Ok(c) = s.dup(shared, Deadline::Inherit) {
        let other: Session<'_, Thread> = Session::new(&w.caller(), c, 0);
        drop(other);
    }
    // And it is dropped with an answer that nobody took.
    let _ = s.call(GIVE, &NOW, &mut body, CapsOut::default());
}

fn world() -> (World, CSlot, CSlot) {
    let mut w = World::new();
    let (shared, memory) = (w.fixed(1), w.memory(2));
    (w, shared, memory)
}

#[test]
fn slots_come_back_after_a_failure_anywhere() {
    let (w, shared, memory) = world();
    everything(&w, &shared, &memory);
    let ops = w.client.take_ops();
    for m in [CLOSE, DUP, READY, END, TAKE, READ, OBJECT] {
        let has = |op: &Op| matches!(op, Op::Call(s) if s.method() == m);
        assert!(ops.iter().any(has), "{m:#x}");
    }
    // Only the badge that the test shares is left.
    assert_eq!(w.open(), 1);
    w.done();

    let mut tried = 0;
    for (n, op) in ops.iter().enumerate() {
        let faults = match op {
            // A deletion that fails loses its slot (tests/space.rs).
            Op::Delete(_) => continue,
            Op::Call(_) | Op::Send(_) => &Fault::ALL[..],
            _ => &[Fault::Refuse],
        };
        for f in faults {
            let (w, shared, memory) = world();
            w.client.fault_at(n, *f);
            // Shown when the test fails.
            println!("operation {n}, {op:?}: {f:?}");
            everything(&w, &shared, &memory);
            if *f == Fault::Unreadable {
                // The server was told that its answer to a close came, so the
                // second try looks like a mistake to it.
                w.server.borrow_mut().mistakes.clear();
            }
            w.done();
            tried += 1;
        }
    }
    assert!(tried > 150, "{tried}");
}
