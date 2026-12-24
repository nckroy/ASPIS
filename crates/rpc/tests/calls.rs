// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Calls and binds between nodes, one case at a time (C29).

mod callers;

use aspis_call::testing::fixtures::{COUNTER, ask, how, method::*};
use aspis_rpc::calls::limits::{BINDS_OF_GRANT, CALLS, DIAL_WAIT, IMPORTS, REMEMBERED, RESETS};
use aspis_rpc::calls::{NoNode, State};
use aspis_rpc::peers::Event;
use aspis_rpc::peers::limits::SECOND;
use callers::nodes::stand_in::StandIn;
use callers::nodes::{MS, World};
use callers::{Answered, Call, ECHO, Manager, On, Town, bind_body, body_of, who};
use idl_rt::error::Outcome;

const A: usize = 0;
const B: usize = 1;

/// The name and the outcome of an error.
fn no(a: &Answered) -> (&'static str, Outcome) {
    a.got.no()
}

fn run_of(n: u32) -> Vec<u8> {
    ask(how::REPLY, n).octets()
}

/// Node A has a session of a manager of node B's.
fn with_echo(seed: u64) -> (Town, callers::Shared<callers::Echo>, On) {
    let mut town = Town::pair(seed);
    let echo = town.echo(B, 1);
    let node = town.node(A, 1, B);
    let session = town.bound(node, ECHO);
    (town, echo, session)
}

fn with_shop(seed: u64) -> (Town, callers::Shared<callers::Shop>, On, On) {
    let mut town = Town::pair(seed);
    let shop = town.shop(B, 1);
    let node = town.node(A, 1, B);
    let session = town.bound(node, COUNTER.id);
    (town, shop, node, session)
}

#[test]
fn a_bind_and_a_call_each_way() {
    let mut town = Town::pair(1);
    let shops = [town.shop(0, 1), town.shop(1, 1)];
    for side in 0..2 {
        let node = town.node(side, 5, 1 - side);
        let session = town.bound(node, COUNTER.id);
        let call = town.call(session, RUN, Some(SECOND), &run_of(1));
        let got = town.wait(call);
        assert_eq!(got.got.told().run, 1);
        assert_eq!(shops[1 - side].borrow().ran(call.id), 1);
        let close = town.call(session, 0xFF04, None, &[]);
        assert!(town.wait(close).got.is_reply());
    }
    town.run_for(3 * SECOND);
    town.rest(&[1, 1]);
    for s in shops {
        let s = s.borrow();
        assert_eq!(s.exported, 1);
        // The session is closed at its manager.
        assert_eq!(s.sessions(), 0);
    }
}

#[test]
fn a_session_that_the_engine_has_no_room_for_is_closed() {
    let mut town = Town::pair(9);
    let shop = town.shop(B, 1);
    let node = town.node(A, 1, B);
    town.sides[B].desk.full = true;
    let call = town.bind(node, COUNTER.id, Some(5 * SECOND));
    assert_eq!(no(&town.wait(call)), ("no_memory", Outcome::Failed));
    town.run_for(SECOND);
    assert_eq!((shop.borrow().exported, shop.borrow().sessions()), (1, 0));
    town.sides[B].desk.full = false;
    // The worker takes the next job as if nothing had been.
    let call = town.bind(node, COUNTER.id, Some(5 * SECOND));
    assert!(town.wait(call).session.is_some());
    town.run_for(SECOND);
    town.rest(&[2, 0]);
}

#[test]
fn bodies_of_every_length() {
    let (mut town, echo, session) = with_echo(2);
    for n in [4, 920, 928, 929, 951, 952, 953, 954, 65_536, 262_144] {
        for (there, back) in [(n, 4), (4, n), (n, n)] {
            let call = town.call(session, 1, Some(20 * SECOND), &body_of(there, back));
            let got = town.wait(call).got;
            assert!(got.is_reply(), "{n}: {:?}", got.error);
            assert_eq!(got.body, body_of(back, 0), "{n}");
            assert_eq!(echo.borrow().got.last(), Some(&there));
        }
    }
    let ran = echo.borrow().total();
    let call = town.call(session, 1, None, &body_of(262_145, 4));
    assert_eq!(no(&town.wait(call)), ("too_large", Outcome::Refused));
    // The manager ran this one, and nobody can have its answer.
    let call = town.call(session, 1, None, &body_of(4, 262_145));
    assert_eq!(town.wait(call).got.error().outcome, Outcome::Failed);
    assert_eq!(echo.borrow().total(), ran + 1);
    town.run_for(SECOND);
    town.rest(&[2, 0]);
}

// ---- Where a call is when the connection ends ---------------------------------------

/// Nothing gets through any more, until every call has ended.
fn cut(town: &mut Town) {
    town.net.cut.insert((A, B));
}

#[test]
fn it_waits_for_a_connection() {
    let mut town = Town::pair(3);
    let echo = town.echo(B, 1);
    cut(&mut town);
    let node = town.node(A, 1, B);
    let start = town.now();
    let call = town.bind(node, ECHO, Some(60 * SECOND));
    let got = town.wait(call);
    assert_eq!(no(&got), ("unreachable", Outcome::Unreachable));
    assert_eq!(got.at, start + DIAL_WAIT);
    // One with less time than that waits no longer than it has.
    let start = town.now();
    let call = town.bind(node, ECHO, Some(SECOND));
    let got = town.wait(call);
    assert_eq!(no(&got), ("deadline_passed", Outcome::Unreachable));
    assert_eq!(got.at, start + SECOND);
    assert_eq!(echo.borrow().sessions(), 0);
    // Nobody knows where the third one is.
    let mut net = World::<StandIn>::new(3);
    net.add(who(0));
    net.add(who(1));
    let mut town = Town::of(net, 2);
    let node = town.node(A, 1, B);
    let call = town.bind(node, ECHO, None);
    let now = town.now();
    let got = town.wait(call);
    assert_eq!(no(&got), ("unreachable", Outcome::Unreachable));
    assert_eq!(got.at, now, "it isn't waited for");
}

#[test]
fn it_waits_for_its_turn_or_is_half_written() {
    let (mut town, echo, session) = with_echo(4);
    town.run_for(5 * SECOND);
    let calls: Vec<Call> = (0..4)
        .map(|_| town.call(session, 1, Some(120 * SECOND), &body_of(262_144, 4)))
        .collect();
    // The first octets are there, and the rest can't be before the other
    // node has said so.
    town.run_for(7 * MS);
    cut(&mut town);
    for call in calls {
        let got = town.wait(call);
        // The session has ended with it.
        assert_eq!(got.got.error().outcome, Outcome::Unreachable, "{got:?}");
        assert_eq!(echo.borrow().ran(call.id), 0);
    }
}

#[test]
fn it_is_written_and_nobody_has_answered() {
    let (mut town, echo, session) = with_echo(5);
    echo.borrow_mut().takes = 5 * SECOND;
    let runs = town.call(session, 1, Some(120 * SECOND), &body_of(4, 4));
    town.run_for(100 * MS);
    cut(&mut town);
    // This one is written, and never comes.
    let lost = town.call(session, 1, Some(120 * SECOND), &body_of(4, 4));
    for (call, ran) in [(runs, 1), (lost, 0)] {
        let got = town.wait(call);
        assert_eq!(no(&got), ("indeterminate", Outcome::Indeterminate));
        assert_eq!(echo.borrow().ran(call.id), ran);
    }
}

#[test]
fn the_other_node_refuses_it() {
    let mut town = Town::pair(6);
    let shop = town.shop(B, 1);
    let node = town.node(A, 1, B);
    // It has no such interface, and no such method for the node itself.
    let call = town.bind(node, [9; 32], None);
    assert_eq!(no(&town.wait(call)), ("no_such_object", Outcome::Refused));
    let call = town.call(node, 7, None, &[]);
    assert_eq!(no(&town.wait(call)), ("no_such_method", Outcome::Refused));
    let call = town.call(node, 1, None, &[1, 2, 3]);
    assert_eq!(no(&town.wait(call)), ("malformed", Outcome::Refused));
    // What the manager itself refuses goes through as it is.
    let session = town.bound(node, COUNTER.id);
    let call = town.call(session, RUN, None, &ask(how::REFUSE, 0).octets());
    assert_eq!(no(&town.wait(call)), ("own", Outcome::Refused));
    let call = town.call(session, HERE, None, &run_of(0));
    assert_eq!(no(&town.wait(call)), ("local_only", Outcome::Refused));
    let call = town.call(node, 1, None, &bind_body(COUNTER.id, 2));
    assert_eq!(town.wait(call).got.error().outcome, Outcome::Refused);
    assert_eq!(shop.borrow().total(), 0);
}

#[test]
fn the_manager_never_answers() {
    let (mut town, echo, session) = with_echo(7);
    echo.borrow_mut().silent = true;
    // Its client waits longer than the other node lets it run.
    let call = town.call(session, 1, Some(120 * SECOND), &body_of(4, 4));
    let start = town.now();
    let got = town.wait(call);
    assert_eq!(no(&got), ("indeterminate", Outcome::Indeterminate));
    let took = got.at - start;
    assert!((59 * SECOND..63 * SECOND).contains(&took), "{took}");
    assert_eq!(echo.borrow().ran(call.id), 1);
    // And here the client's time ends first.
    let call = town.call(session, 1, Some(2 * SECOND), &body_of(4, 4));
    let start = town.now();
    let got = town.wait(call);
    assert_eq!(got.got.error().outcome, Outcome::Indeterminate);
    assert!(got.at - start <= 2 * SECOND);
    town.run_for(5 * SECOND);
    assert_eq!(town.held()[B].workers, 0);
}

#[test]
fn its_answer_is_lost() {
    let (mut town, shop, _, session) = with_shop(8);
    shop.borrow_mut().takes = 100 * MS;
    let id = town.fresh();
    let until = town.now() + 55 * SECOND;
    let call = town.send(session, RUN, id, until, &run_of(1));
    town.run_for(50 * MS);
    cut(&mut town);
    let got = town.wait(call);
    assert_eq!(no(&got), ("indeterminate", Outcome::Indeterminate));
    town.net.cut.clear();
    // The session went with the connection, since nothing of it came for so
    // long. A new one doesn't know the old one's requests.
    assert_eq!(shop.borrow().ran(id), 1);
    let again = town.send(session, RUN, id, until, &run_of(1));
    let got = no(&town.wait(again)).0;
    assert_eq!(got, "session_ended");
    assert_eq!(shop.borrow().ran(id), 1);
}

/// A client may ask again for as long as it said that it waits. But the other
/// node runs a call for a minute at most, and its manager forgets the ID soon
/// after. From then on this node sends it no more.
#[test]
fn a_repeat_after_more_than_a_minute() {
    let (mut town, shop, _, session) = with_shop(26);
    shop.borrow_mut().takes = 100 * MS;
    let run = |town: &mut Town, id, until| {
        let call = town.send(session, RUN, id, until, &run_of(1));
        town.wait(call)
    };
    let mut ids = Vec::new();
    for (again, runs) in [(50, true), (59, true), (61, false), (70, false)] {
        let id = town.fresh();
        let (start, until) = (town.now(), town.now() + 300 * SECOND);
        let call = town.send(session, RUN, id, until, &run_of(1));
        town.run_for(50 * MS);
        town.leave(session, call, true);
        town.run_for(start + again * SECOND - town.now());
        let got = run(&mut town, id, until);
        if runs {
            assert!(got.got.is_reply() && got.got.replayed, "{again}");
        } else {
            // Nobody will ever know, and it isn't told to come again.
            assert_eq!(no(&got), ("indeterminate", Outcome::Indeterminate));
            assert_eq!(got.at, start + again * SECOND);
            let got = run(&mut town, id, until);
            assert_eq!(no(&got), ("indeterminate", Outcome::Indeterminate));
        }
        assert_eq!(shop.borrow().ran(id), 1, "{again}");
        ids.push((id, start, until));
    }
    let repeats = town.sides[A].calls.repeats();
    assert_eq!(repeats.calls, 6);
    let after = 69 * SECOND..=70 * SECOND;
    assert!(after.contains(&repeats.after), "{repeats:?}");
    // One that is on its way when the minute ends is given up then: it could
    // come too late.
    let id = town.fresh();
    let (start, until) = (town.now(), town.now() + 300 * SECOND);
    let call = town.send(session, RUN, id, until, &run_of(1));
    town.run_for(50 * MS);
    town.leave(session, call, true);
    town.run_for(start + 55 * SECOND - town.now());
    cut(&mut town);
    let got = run(&mut town, id, until);
    assert_eq!(no(&got), ("indeterminate", Outcome::Indeterminate));
    assert_eq!(got.at, start + 60 * SECOND);
    town.net.cut.clear();
    town.run_for(30 * SECOND);
    assert_eq!(shop.borrow().ran(id), 1);
}

/// A call without a deadline has 30 s, whoever asks how often. Its manager
/// forgets it a little later, so a repeat with new time would run again.
#[test]
fn a_repeat_gets_no_new_time() {
    let (mut town, shop, _, session) = with_shop(27);
    shop.borrow_mut().takes = 100 * MS;
    for (again, runs) in [(25, true), (31, false), (40, false), (54, false)] {
        let id = town.fresh();
        let call = town.send(session, RUN, id, 0, &run_of(1));
        town.run_for(50 * MS);
        town.leave(session, call, true);
        town.run_for(again * SECOND);
        let call = town.send(session, RUN, id, 0, &run_of(1));
        let got = town.wait(call);
        if runs {
            assert!(got.got.is_reply() && got.got.replayed, "{again}");
        } else {
            let late = ("deadline_passed", Outcome::Unreachable);
            assert_eq!(no(&got), late, "{again}");
        }
        assert_eq!(shop.borrow().ran(id), 1, "{again}");
        // Nor when it says how long it has now.
        let call = town.send(session, RUN, id, town.now() + 50 * SECOND, &run_of(1));
        let got = town.wait(call);
        assert!(runs || no(&got).0 == "deadline_passed", "{again}");
        assert_eq!(shop.borrow().ran(id), 1, "{again}");
        town.run_for(61 * SECOND);
    }
}

/// The way there and back is taken off a call's time, so that the answer is
/// back in it.
#[test]
fn the_round_trip_is_taken_off() {
    let (mut town, echo, session) = with_echo(28);
    town.net.latency = (500 * MS, 500 * MS);
    // Until it knows how far the other node is.
    for _ in 0..30 {
        let call = town.call(session, 1, Some(20 * SECOND), &body_of(4, 4));
        assert!(town.wait(call).got.is_reply());
    }
    let until = town.now() + 10 * SECOND;
    let call = town.call(session, 1, Some(10 * SECOND), &body_of(4, 4));
    assert!(town.wait(call).got.is_reply());
    let theirs = echo.borrow().until[&call.id];
    // An answer of that moment is on its way for half a second.
    let early = until - theirs;
    assert!((400 * MS..700 * MS).contains(&early), "{early}");
    let (ran, now) = (echo.borrow().total(), town.now());
    let call = town.call(session, 1, Some(900 * MS), &body_of(4, 4));
    let got = town.wait(call);
    assert_eq!(no(&got), ("deadline_passed", Outcome::Unreachable));
    assert_eq!(got.at, now, "it isn't sent");
    town.run_for(5 * SECOND);
    assert_eq!(echo.borrow().total(), ran);
    // What is taken off is what the way took lately. Once it is shorter, an
    // answer is there sooner than that.
    let trips = |town: &Town| town.sides[A].calls.trips();
    let before = trips(&town);
    town.net.latency = (5 * MS, 5 * MS);
    let call = town.call(session, 1, Some(10 * SECOND), &body_of(4, 4));
    assert!(town.wait(call).got.is_reply());
    let after = trips(&town);
    assert_eq!(after.answered, before.answered + 1);
    assert_eq!(after.sooner, before.sooner + 1);
    assert!((700 * MS..1_000 * MS).contains(&after.by), "{after:?}");
}

/// Nothing is held of the other node but a call, for longer than a connection
/// lasts on which nothing is said.
#[test]
fn a_call_alone_keeps_the_connection() {
    let mut town = Town::pair(29);
    let echo = town.echo(B, 1);
    echo.borrow_mut().takes = 40 * SECOND;
    let node = town.node(A, 1, B);
    let call = town.bind(node, ECHO, Some(58 * SECOND));
    let badge = town.wait(call).session.expect("a session");
    let session = On { side: A, badge };
    // Its session is closed while it runs.
    let call = town.call(session, 1, Some(58 * SECOND), &body_of(4, 4));
    town.run_for(100 * MS);
    let close = town.call(session, 0xFF04, None, &[]);
    assert!(town.wait(close).got.is_reply());
    let got = town.wait(call);
    assert!(got.got.is_reply(), "{:?}", got.got.error);
    town.run_for(5 * SECOND);
    town.rest(&[1, 0]);
    assert_eq!(echo.borrow().sessions(), 0);
}

// ---- What a manager keeps ---------------------------------------------------------------

#[test]
fn a_remote_sessions_answers_are_kept_for_the_whole_time() {
    let (mut town, shop, node, session) = with_shop(9);
    let until = town.now() + 40 * SECOND;
    let (run, bind) = (town.fresh(), town.fresh());
    let call = |town: &mut Town| {
        let call = town.send(session, RUN, run, until, &run_of(1));
        town.wait(call).got
    };
    let binds = |town: &mut Town| {
        let call = town.send(node, 1, bind, until, &bind_body(COUNTER.id, 1));
        let got = town.wait(call);
        (got.got.replayed, got.session.is_some())
    };
    assert!(!call(&mut town).replayed);
    assert_eq!(binds(&mut town), (false, true));
    assert_eq!(shop.borrow().sessions(), 2);
    // Its client had both answers. But no manager can know that of a client
    // on another node, and so it keeps them.
    town.run_for(30 * SECOND);
    let got = call(&mut town);
    assert!(got.replayed && got.is_reply());
    assert_eq!(shop.borrow().ran(run), 1);
    assert_eq!(binds(&mut town), (true, true));
    town.run_for(SECOND);
    // It is the same session, once at each node and twice at the client.
    assert_eq!(shop.borrow().sessions(), 2);
    let h = town.held();
    assert_eq!((h[A].imports, h[A].proxies, h[B].exports), (2, 3, 2));
    town.end_grant(A, 1);
    town.run_for(3 * SECOND);
    town.rest(&[0, 0]);
    assert_eq!(shop.borrow().sessions(), 0);
}

#[test]
fn a_manager_that_does_not_know_session_exported() {
    let mut town = Town::pair(10);
    let shop = town.shop(B, 1);
    shop.borrow_mut().old = true;
    let node = town.node(A, 1, B);
    let call = town.bind(node, COUNTER.id, None);
    let got = no(&town.wait(call));
    assert_eq!(got, ("capability_not_remotable", Outcome::Failed));
    assert_eq!(shop.borrow().exported, 1);
    // Its session is closed, and the other node never heard of it.
    assert_eq!(shop.borrow().sessions(), 0);
    let h = town.held();
    assert_eq!((h[A].imports, h[B].exports), (0, 0));
}

// ---- Many at once -------------------------------------------------------------------------

/// Makes this many calls with long bodies there and back, by four clients,
/// each of which asks again when it is told to. The calls, and what came.
fn many(
    town: &mut Town,
    echo: &callers::Shared<callers::Echo>,
    count: usize,
    octets: usize,
    time: u64,
    takes: u64,
) -> Vec<(Call, Answered)> {
    let mut sessions = Vec::new();
    for grant in 1..=4 {
        let node = town.node(A, grant, B);
        sessions.push(town.bound(node, ECHO));
    }
    echo.borrow_mut().takes = takes;
    let until = town.now() + time;
    let body = body_of(octets, octets);
    let send = |town: &mut Town, i: usize, id| town.send(sessions[i % 4], 1, id, until, &body);
    let mut open: Vec<(usize, Call)> = Vec::new();
    for i in 0..count {
        let id = town.fresh();
        open.push((i, send(town, i, id)));
    }
    let mut again: Vec<(u64, usize, [u8; 16])> = Vec::new();
    let mut done = Vec::new();
    while !open.is_empty() || !again.is_empty() {
        let now = town.now();
        assert!(now <= until + SECOND, "{:?}", town.held());
        while let Some(at) = again.iter().position(|(t, ..)| *t <= now) {
            let (_, i, id) = again.swap_remove(at);
            open.push((i, send(town, i, id)));
        }
        open.retain(|(i, call)| {
            let Some(got) = town.answer(*call) else {
                return true;
            };
            let retry = got.got.error.as_ref().and_then(|e| e.retry_after);
            match retry.filter(|r| now + r < until) {
                Some(retry) => again.push((now + retry, *i, call.id)),
                None => {
                    assert!(got.at <= until, "{}", got.at);
                    done.push((*call, got.clone()));
                }
            }
            false
        });
        let next = again.iter().map(|(t, ..)| *t).min();
        town.step(next.unwrap_or(until + SECOND));
    }
    done
}

#[test]
fn long_calls_at_once_with_loss() {
    for count in [5, 32] {
        let mut town = Town::pair(11);
        let echo = town.echo(B, 1);
        town.net.loss = 2;
        let done = many(&mut town, &echo, count, 262_144, 120 * SECOND, 10 * MS);
        assert_eq!(done.len(), count);
        for (call, got) in done {
            assert!(got.got.is_reply(), "{:?}", got.got.error);
            assert_eq!(got.got.body, body_of(262_144, 0));
            assert_eq!(echo.borrow().ran(call.id), 1);
        }
        town.run_for(5 * SECOND);
        town.rest(&[8, 0]);
    }
}

#[test]
fn long_calls_at_once_to_a_slow_manager() {
    for count in [5, 32] {
        let mut town = Town::pair(12);
        let echo = town.echo(B, 1);
        let done = many(&mut town, &echo, count, 262_144, 30 * SECOND, 5 * SECOND);
        assert_eq!(done.len(), count);
        let (mut replies, mut refused) = (0, 0);
        for (call, got) in done {
            let ran = echo.borrow().ran(call.id);
            match got.got.error.as_ref().map(|e| e.outcome) {
                None => {
                    replies += 1;
                    assert_eq!(ran, 1);
                }
                Some(Outcome::Indeterminate) => {}
                Some(Outcome::Unreachable) => assert_eq!(ran, 0),
                Some(Outcome::Refused) => {
                    assert_eq!((no(&got).0, ran), ("overloaded", 0));
                    refused += 1;
                }
                other => panic!("{other:?}: {:?}", got.got.error),
            }
        }
        // The others wait for no longer than it takes to say that.
        assert!(refused <= count.saturating_sub(CALLS.most), "{refused}");
        // Two at a time, for 30 s.
        assert!(replies >= count.min(8), "{replies}");
        town.run_for(10 * SECOND);
        town.rest(&[8, 0]);
    }
}

#[test]
fn a_thousand_quick_calls_without_a_deadline() {
    let (mut town, echo, session) = with_echo(13);
    for i in 0..1000 {
        let call = town.call(session, 1, None, &body_of(4 + i % 50, 4));
        assert!(town.wait(call).got.is_reply(), "call {i}");
    }
    assert_eq!(echo.borrow().total(), 1000);
    town.run_for(SECOND);
    town.rest(&[2, 0]);
}

#[test]
fn a_client_that_gives_up_seventeen_calls() {
    let (mut town, echo, session) = with_echo(14);
    let node = town.node(A, 2, B);
    let other = town.bound(node, ECHO);
    town.run_for(2 * SECOND);
    let start = town.now();
    let mut last = None;
    for i in 0..=REMEMBERED {
        let call = town.call(session, 1, None, &body_of(4, 4));
        if i == REMEMBERED {
            last = Some(town.wait(call));
            break;
        }
        // It is on its way.
        town.step(town.now() + MS);
        town.leave(session, call, true);
        assert_eq!(town.held()[A].remembered, i + 1);
        // The other goes on.
        let call = town.call(other, 1, None, &body_of(4, 4));
        assert!(town.wait(call).got.is_reply());
    }
    let last = last.unwrap();
    assert_eq!(no(&last), ("overloaded", Outcome::Refused));
    // Until the first one is forgotten.
    let retry = last.got.error().retry_after.unwrap();
    assert_eq!(town.now() + retry, start + 60 * SECOND);
    let call = town.call(other, 1, None, &body_of(4, 4));
    assert!(town.wait(call).got.is_reply());
    town.run_for(retry);
    let call = town.call(session, 1, None, &body_of(4, 4));
    assert!(town.wait(call).got.is_reply());
    let echo = echo.borrow();
    assert!(echo.ran.values().all(|n| *n == 1));
}

#[test]
fn one_node_fills_the_manager_and_another_goes_on() {
    let mut net = World::<StandIn>::new(15);
    for i in 0..3 {
        net.add(who(i));
    }
    for (host, other) in [(0, 1), (1, 0), (2, 1), (1, 2)] {
        net.introduce(host, other);
    }
    let mut town = Town::of(net, 3);
    let shop = town.shop(B, 2);
    let bad = town.node(2, 1, B);
    // Sessions until it gets no more, and answers that are kept.
    let mut sessions = Vec::new();
    let mut full = 0;
    for _ in 0..40 {
        let call = town.bind(bad, COUNTER.id, Some(50 * SECOND));
        match town.wait(call).session {
            Some(badge) => sessions.push(On { side: 2, badge }),
            None => full += 1,
        }
    }
    assert!(!sessions.is_empty() && full > 0);
    let mut kept = 0;
    let mut refused = 0;
    for i in 0..60 {
        let on = sessions[i % sessions.len()];
        let call = town.call(on, RUN, Some(50 * SECOND), &run_of(1));
        match town.wait(call).got.error {
            None => kept += 1,
            Some(e) => {
                assert_eq!(e.outcome, Outcome::Refused);
                refused += 1;
            }
        }
    }
    assert!(refused > 0, "{kept} are kept");
    // And as many long requests as it may send.
    for on in &sessions {
        town.call(*on, STORE, Some(50 * SECOND), &{
            let mut b = ask(how::REPLY, 60_000).octets();
            b.extend(vec![1; 60_000]);
            b
        });
    }
    let node = town.node(A, 1, B);
    let session = town.bound(node, COUNTER.id);
    for i in 0..4 {
        let call = town.call(session, RUN, Some(50 * SECOND), &run_of(1));
        let got = town.wait(call).got;
        assert!(got.is_reply(), "call {i}: {:?}", got.error);
        assert_eq!(shop.borrow().ran(call.id), 1);
    }
}

// ---- What ends ------------------------------------------------------------------------------

#[test]
fn a_client_gives_up_and_the_manager_hears_of_it() {
    let (mut town, echo, session) = with_echo(16);
    echo.borrow_mut().takes = 3 * SECOND;
    let call = town.call(session, 1, Some(20 * SECOND), &body_of(4, 4));
    town.run_for(100 * MS);
    town.leave(session, call, true);
    town.run_for(100 * MS);
    assert_eq!(echo.borrow().canceled, [call.id]);
    // The worker stays with the manager until that has answered.
    assert_eq!(town.held()[B].workers, 1);
    town.run_for(3 * SECOND);
    assert_eq!(town.held()[B].workers, 0);
    assert_eq!(town.held()[B].coming, 0);
}

#[test]
fn a_node_that_gives_up_call_after_call() {
    let (mut town, echo, session) = with_echo(17);
    echo.borrow_mut().takes = 20 * MS;
    let ended = |t: &Town| {
        let events = t.net.events(A).into_iter();
        events.filter(|e| matches!(e, Event::Ended { .. })).count()
    };
    let mut tries = 0;
    while ended(&town) == 0 {
        tries += 1;
        assert!(tries < 3 * RESETS, "it may go on");
        // With so little time, that nobody remembers them for long: this
        // node lets no client give up many that it might repeat.
        let call = town.call(session, 1, Some(100 * MS), &body_of(4, 4));
        town.run_for(12 * MS);
        town.leave(session, call, true);
        town.run_for(20 * MS);
    }
    assert!(tries >= RESETS, "{tries}");
    assert_eq!(town.held()[B].exports, 0);
}

#[test]
fn a_session_that_its_manager_has_ended() {
    let (mut town, echo, session) = with_echo(18);
    let dup = town.call(session, 0xFF08, None, &[]);
    let dup = On {
        side: A,
        badge: town.wait(dup).session.unwrap(),
    };
    let call = town.call(dup, 1, None, &body_of(4, 4));
    assert!(town.wait(call).got.is_reply());
    drop(echo);
    let (mut town, shop, _, session) = with_shop(18);
    shop.borrow_mut().end_sessions();
    let call = town.call(session, RUN, None, &run_of(1));
    let got = no(&town.wait(call));
    assert_eq!(got, ("session_ended", Outcome::Unreachable));
    town.run_for(SECOND);
    // The other node knows it too.
    let h = town.held();
    assert_eq!((h[A].imports, h[A].proxies, h[B].exports), (0, 0, 0));
    let call = town.call(session, RUN, None, &run_of(1));
    assert_eq!(no(&town.wait(call)), ("session_ended", Outcome::Refused));
}

#[test]
fn a_client_that_ends() {
    let (mut town, echo, session) = with_echo(19);
    echo.borrow_mut().takes = SECOND;
    town.call(session, 1, None, &body_of(4, 4));
    town.run_for(100 * MS);
    town.end_grant(A, 1);
    assert!(!town.sides[A].desk.has(session.badge));
    town.run_for(5 * SECOND);
    town.rest(&[0, 0]);
    assert_eq!(town.held()[B].exports, 0);
    assert_eq!(echo.borrow().sessions(), 0);
}

#[test]
fn a_long_body_that_is_gone() {
    let (mut town, echo, session) = with_echo(20);
    let call = town.call(session, 1, None, &body_of(262_144, 4));
    town.step(town.now() + MS);
    town.sides[A].desk.no_memory = true;
    let got = town.wait(call);
    assert_eq!(got.got.no().0, "malformed");
    town.run_for(SECOND);
    assert_eq!(echo.borrow().ran(call.id), 0);
    town.rest(&[2, 0]);
    // The other node's place is free again.
    town.sides[A].desk.no_memory = false;
    let call = town.call(session, 1, None, &body_of(262_144, 262_144));
    assert!(town.wait(call).got.is_reply());
}

// ---- What doesn't cross -------------------------------------------------------------------------

#[test]
fn the_kernels_objects_and_streams_stay() {
    let (mut town, shop, node, session) = with_shop(21);
    let call = town.call_with_cap(session, TAKE);
    let refused = ("capability_not_remotable", Outcome::Unreachable);
    assert_eq!(no(&town.wait(call)), refused);
    let call = town.call_with_cap(node, 1);
    assert_eq!(no(&town.wait(call)), refused);
    // These ran, more often than a session may have streams, and each is
    // closed again.
    let failed = ("capability_not_remotable", Outcome::Failed);
    for (method, n, times) in [(WATCH, 0, 5), (GIVE, 1, 1), (GIVE, 2, 1)] {
        for i in 0..times {
            let call = town.call(session, method, None, &run_of(n));
            assert_eq!(no(&town.wait(call)), failed, "method {method}, {i}");
        }
    }
    assert_eq!(shop.borrow().sessions(), 1);
}

#[test]
fn methods_of_the_protocol() {
    let (mut town, _, node, session) = with_shop(22);
    for (on, method, body, name) in [
        (
            session,
            0xFF01,
            &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1][..],
            "no_such_stream",
        ),
        (session, 0xFF02, &[0, 0, 0, 1], "no_such_stream"),
        (session, 0xFF05, &[], "no_such_method"),
        (session, 0xFF04, &[1], "malformed"),
        (node, 0xFF04, &[], "no_such_method"),
        (node, 0xFF08, &[], "no_such_method"),
    ] {
        let call = town.call(on, method, None, body);
        let got = no(&town.wait(call));
        assert_eq!(got, (name, Outcome::Refused), "{method:#x}");
    }
    // A session that is used from here is remote where it lives.
    let call = town.call(session, 0xFF09, None, &[7; 32]);
    assert!(town.wait(call).got.is_reply());
    // Two badges for one session, which ends with the last.
    let call = town.call(session, 0xFF08, None, &[]);
    let dup = On {
        side: A,
        badge: town.wait(call).session.unwrap(),
    };
    for (on, exports) in [(session, 1), (dup, 0)] {
        let call = town.call(dup, RUN, None, &run_of(1));
        assert!(town.wait(call).got.is_reply());
        let call = town.call(on, 0xFF04, None, &[]);
        assert!(town.wait(call).got.is_reply());
        town.run_for(SECOND);
        assert_eq!(town.held()[B].exports, exports);
    }
}

#[test]
fn request_ids_that_stay_here() {
    let (mut town, shop, _, session) = with_shop(23);
    let call = town.send(session, RUN, *b"SPWN000000000001", 0, &run_of(1));
    assert_eq!(no(&town.wait(call)), ("unreachable", Outcome::Unreachable));
    let call = town.send(session, RUN, [0; 16], 0, &run_of(1));
    assert_eq!(no(&town.wait(call)), ("malformed", Outcome::Refused));
    // A repeat takes the place of the first, and it is one request.
    shop.borrow_mut().takes = SECOND;
    let id = town.fresh();
    let first = town.send(session, RUN, id, 0, &run_of(1));
    town.run_for(100 * MS);
    let again = town.send(session, RUN, id, 0, &run_of(1));
    assert_eq!(town.wait(first).got.error().outcome, Outcome::Indeterminate);
    let other = town.send(session, RUN, id, 0, &ask(how::REPLY, 1).octets()[..4]);
    assert_eq!(no(&town.wait(other)), ("malformed", Outcome::Refused));
    assert!(town.wait(again).got.is_reply());
    assert_eq!(shop.borrow().ran(id), 1);
}

#[test]
fn no_more_sessions_than_there_is_room_for() {
    let (mut town, echo, session) = with_echo(24);
    let node = town.node(A, 1, B);
    let most = IMPORTS.most;
    for _ in 1..most {
        town.bound(node, ECHO);
    }
    // Before anything is sent.
    let had = echo.borrow().sessions();
    let call = town.bind(node, ECHO, None);
    assert_eq!(no(&town.wait(call)), ("resource_limit", Outcome::Refused));
    let call = town.call(session, 0xFF08, None, &[]);
    assert_eq!(no(&town.wait(call)), ("resource_limit", Outcome::Refused));
    assert_eq!((had, echo.borrow().sessions()), (most, most));
    let call = town.call(session, 0xFF04, None, &[]);
    town.wait(call);
    town.bound(node, ECHO);
}

// ---- What a node's programs may ask ------------------------------------------------------------------

#[test]
fn nodes_and_how_they_stand() {
    let mut town = Town::pair(25);
    let id = who(B).id;
    let state = |town: &mut Town| {
        let calls = &town.sides[A].calls;
        town.net
            .with(A, |peers, turn| calls.state(peers, turn, &id))
    };
    assert_eq!(state(&mut town), State::Idle);
    let node = town.node(A, 1, B);
    assert_eq!(town.node(A, 1, B), node, "one badge for each grant");
    assert_ne!(town.node(A, 2, B), node);
    town.sides[A].calls.take_changed();
    let call = town.bind(node, ECHO, None);
    assert_eq!(state(&mut town), State::Trying);
    assert!(town.sides[A].calls.take_changed());
    town.wait(call);
    assert_eq!(state(&mut town), State::Connected);
    assert!(town.sides[A].calls.take_changed());

    let side = &mut town.sides[A];
    let peers = &town.net.hosts[A].peers;
    let mut ask = |grant, id| {
        let got = side.calls.node(peers, &mut side.desk, grant, id);
        got.map(|_| ())
    };
    assert_eq!(ask(3, who(A).id), Err(NoNode::NotANode));
    let fake = |n: u8| {
        let mut octets = *id.as_octets();
        octets[0] ^= n;
        aspis_object_id::ObjectId::from_octets(octets)
    };
    for n in 0..BINDS_OF_GRANT {
        assert_eq!(ask(3, fake(n as u8)), Ok(()));
    }
    assert_eq!(ask(3, fake(100)), Err(NoNode::Full));
}
