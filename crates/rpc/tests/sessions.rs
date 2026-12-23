// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sessions that go with a call or an answer to another node, one case at a
//! time (C29).
//!
//! The managers here count every badge that they have given and that nobody
//! has closed. Whatever a test does, in the end that is what it was.

mod callers;

use aspis_call::testing::fixtures::{COUNTER, ask, how, method::OPEN, method::RUN};
use aspis_rpc::calls::limits::{EXPORTS, IMPORTS, MARK, UNCLOSED};
use aspis_rpc::peers::limits::SECOND;
use callers::hub::{HUB, Hub, does};
use callers::nodes::{MS, World};
use callers::{Answered, Call, Manager, On, Shared, Thing, Town, who};
use idl_rt::error::Outcome;

const A: usize = 0;
const B: usize = 1;
const C: usize = 2;

const NOT_REMOTABLE: &str = "capability_not_remotable";

fn no(a: &Answered) -> (&'static str, Outcome) {
    a.got.no()
}

/// Two nodes with a hub each, and a client at A that has a session of B's.
struct Pair {
    town: Town,
    hubs: Vec<Shared<Hub>>,
    /// A's bind capability for B, and the session.
    node: On,
    far: On,
}

/// The number of the hub in each node's list.
const THE_HUB: usize = 0;

impl Pair {
    fn new(seed: u64) -> Pair {
        Pair::of(Town::pair(seed))
    }

    fn of(mut town: Town) -> Pair {
        let hubs: Vec<_> = (0..town.sides.len()).map(|i| town.hub(i, 2)).collect();
        let node = town.node(A, 1, B);
        let far = town.bound(node, HUB);
        Pair {
            town,
            hubs,
            node,
            far,
        }
    }

    /// A session that a program has at its own node.
    fn own(&mut self, side: usize) -> Thing {
        Thing::Manager(THE_HUB, self.hubs[side].borrow_mut().open(None))
    }

    fn live(&self, side: usize) -> usize {
        self.hubs[side].borrow().badges.len()
    }

    /// Calls with these sessions, and waits for the answer.
    fn call(&mut self, on: On, method: u16, n: u8, passes: &[Thing]) -> Answered {
        let call = self.start(on, method, n, passes);
        self.town.wait(call)
    }

    fn start(&mut self, on: On, method: u16, n: u8, passes: &[Thing]) -> Call {
        let id = self.town.fresh();
        let until = self.town.now() + 20 * SECOND;
        self.town.pass(on, method, id, until, &[n], passes)
    }

    fn ok(&mut self, on: On, method: u16, n: u8, passes: &[Thing]) -> Vec<Thing> {
        let got = self.call(on, method, n, passes);
        assert!(got.got.is_reply(), "{method}: {:?}", got.got.error);
        got.caps
    }

    /// The one session that the hub of a node keeps for another's.
    fn kept(&self, side: usize) -> On {
        let hub = self.hubs[side].borrow();
        match hub.kept[..] {
            [callers::Arg::Other(Thing::Proxy(badge))] => On { side, badge },
            ref kept => panic!("{kept:?}"),
        }
    }

    /// Everything is closed and forgotten: only these many sessions are left
    /// at each hub, and the client's bind and its session.
    fn end(&mut self, live: &[usize]) {
        self.town.run_for(130 * SECOND);
        let live: Vec<usize> = live.to_vec();
        let has: Vec<usize> = (0..live.len()).map(|i| self.live(i)).collect();
        assert_eq!(has, live, "{:?}", self.town.held());
        let proxies: Vec<usize> = (0..live.len())
            .map(|i| if i == A { 2 } else { 0 })
            .collect();
        self.town.rest(&proxies);
        for (i, h) in self.town.held().iter().enumerate() {
            let expected = match i {
                A => (1, 0),
                B => (0, 1),
                _ => (0, 0),
            };
            assert_eq!((h.imports, h.exports), expected, "node {i}");
        }
    }
}

#[test]
fn a_session_as_a_parameter() {
    let mut p = Pair::new(1);
    let mine = p.own(A);
    p.ok(p.far, does::KEEP, 0, std::slice::from_ref(&mine));
    // It was told before anything left, and once.
    assert_eq!(p.hubs[A].borrow().exported, 1);
    let of = *who(B).id.as_octets();
    let marked: Vec<_> = p.hubs[A].borrow().badges.values().copied().collect();
    assert_eq!(marked, [Some(of)]);
    let kept = p.kept(B);
    // B's program calls it, though A calls B at the same time.
    let call = p.start(kept, does::NEW, 0, &[]);
    p.ok(p.far, does::NEW, 0, &[]);
    assert!(p.town.wait(call).got.is_reply());
    assert_eq!(p.hubs[A].borrow().ran(call.id), 1);
    // A method for clients of its own node only.
    let got = p.call(kept, does::LOCAL, 0, &[]);
    assert_eq!(no(&got), ("local_only", Outcome::Refused));
    assert_eq!(p.live(A), 1);
    p.town.close(B, &Thing::Proxy(kept.badge));
    p.hubs[B].borrow_mut().kept.clear();
    p.end(&[0, 1]);
}

#[test]
fn sessions_in_an_answer() {
    let mut p = Pair::new(2);
    let got = p.ok(p.far, does::NEW, 3, &[]);
    assert_eq!(got.len(), 3);
    assert_eq!(p.live(B), 4);
    for (i, s) in got.iter().enumerate() {
        let Thing::Proxy(badge) = *s else {
            panic!("{s:?}")
        };
        let on = On { side: A, badge };
        assert_eq!(p.ok(on, does::NEW, 1, &[]).len(), 1);
        assert_eq!(p.live(B), 5 + i);
    }
    // The client goes away with what it has.
    p.town.end_grant(A, 1);
    p.town.run_for(3 * SECOND);
    p.town.rest(&[0, 0]);
    assert_eq!((p.live(A), p.live(B)), (0, 0));
}

/// A hundred each way, and each manager has the badges that it had.
#[test]
fn a_hundred_each_way() {
    let mut p = Pair::new(3);
    for _ in 0..100 {
        let mine = p.own(A);
        p.ok(p.far, does::DROP, 0, &[mine]);
        p.town.run_for(20 * MS);
    }
    assert_eq!(p.hubs[A].borrow().exported, 100);
    for _ in 0..100 {
        for s in p.ok(p.far, does::NEW, 1, &[]) {
            p.town.close(A, &s);
        }
        p.town.run_for(20 * MS);
    }
    p.town.run_for(SECOND);
    assert_eq!((p.live(A), p.live(B)), (0, 1));
    p.end(&[0, 1]);
}

/// What a peer gave goes back to it, as one of its own.
#[test]
fn a_session_goes_back() {
    let mut p = Pair::new(4);
    let mine = p.own(A);
    p.ok(p.far, does::KEEP, 0, &[mine]);
    let kept = p.kept(B);
    // The manager at B gives it back. The client gets a new badge of its own
    // node's manager.
    let got = p.ok(p.far, does::BACK, 0, &[]);
    let [Thing::Manager(THE_HUB, _)] = got[..] else {
        panic!("{got:?}");
    };
    assert_eq!(p.live(A), 2);
    assert!(
        p.town
            .at_home(A, &got[0], does::NEW, &[0])
            .unwrap()
            .is_reply()
    );
    // It has been at another node, so it stays remote.
    let local = p.town.at_home(A, &got[0], does::LOCAL, &[0]).unwrap();
    assert_eq!(local.no().0, "local_only");
    // The other node keeps the one that it had, for a repeat. When that is
    // over, only the client's is left.
    assert!(p.town.sides[B].desk.is_there(kept.badge));
    p.town.run_for(60 * SECOND);
    assert!(!p.town.sides[B].desk.is_there(kept.badge));
    assert_eq!(p.live(A), 1);
    p.town.close(A, &got[0]);
    p.end(&[0, 1]);
}

/// A client passes a session back to the node that it is from.
#[test]
fn a_session_goes_home() {
    let mut p = Pair::new(5);
    let more = p.ok(p.far, does::NEW, 2, &[]);
    assert_eq!(p.live(B), 3);
    // Its manager gets one of its own badges, each time.
    p.ok(p.far, does::KEEP, 0, &more);
    let kept = p.hubs[B].borrow().kept.clone();
    let [callers::Arg::Own(one), callers::Arg::Own(two)] = kept[..] else {
        panic!("{kept:?}");
    };
    p.town.run_for(SECOND);
    // The client's are gone, and those are not.
    assert_eq!(p.live(B), 3);
    assert!(p.hubs[B].borrow().badges.contains_key(&one.0));
    let Thing::Proxy(was) = more[0] else { panic!() };
    assert!(!p.town.sides[A].desk.is_there(was));
    for cap in [one, two] {
        p.town.close(B, &Thing::Manager(THE_HUB, cap));
    }
    p.end(&[0, 1]);
}

#[test]
fn a_request_that_ran_nothing_leaves_the_session_with_its_client() {
    let mut p = Pair::new(6);
    let mine = p.own(A);
    let got = p.call(p.far, does::REFUSE, 0, std::slice::from_ref(&mine));
    assert_eq!(no(&got), ("no_such_object", Outcome::Refused));
    p.town.run_for(SECOND);
    let h = p.town.held();
    assert_eq!((h[A].exports, h[B].imports), (0, 0));
    // The client still has it, and can send it once more.
    assert_eq!(p.live(A), 1);
    p.ok(p.far, does::DROP, 0, &[mine]);
    p.town.run_for(SECOND);
    assert_eq!(p.live(A), 0);
    // The other way: one that goes home, and isn't taken.
    let more = p.ok(p.far, does::NEW, 1, &[]);
    let got = p.call(p.far, does::REFUSE, 0, &more);
    assert_eq!(no(&got).1, Outcome::Refused);
    p.town.run_for(SECOND);
    assert_eq!(p.live(B), 2);
    let Thing::Proxy(badge) = more[0] else {
        panic!()
    };
    p.ok(On { side: A, badge }, does::NEW, 0, &[]);
    p.town.close(A, &more[0]);
    p.end(&[0, 1]);
}

/// The same request again, after `overloaded` and after a lost answer: its
/// session is one export, whatever comes.
#[test]
fn a_repeat_brings_the_same_session() {
    let mut p = Pair::new(7);
    // Two calls keep the two workers that A may have busy, and as many wait
    // as may. The next is told to come again.
    p.hubs[B].borrow_mut().takes = SECOND;
    let mut calls = Vec::new();
    for grant in 2..5 {
        let node = p.town.node(A, grant, B);
        let on = p.town.bound(node, HUB);
        calls.push(on);
    }
    let mut busy = Vec::new();
    for on in &calls {
        for _ in 0..7 {
            busy.push(p.start(*on, does::NEW, 0, &[]));
        }
    }
    p.town.run_for(100 * MS);
    // Two have a worker now, so two more may wait.
    for on in &calls {
        busy.push(p.start(*on, does::NEW, 0, &[]));
    }
    p.town.run_for(100 * MS);
    let mine = p.own(A);
    let id = p.town.fresh();
    let until = p.town.now() + 40 * SECOND;
    let mut tries = 0;
    loop {
        tries += 1;
        let call = p.town.pass(
            p.far,
            does::KEEP,
            id,
            until,
            &[0],
            std::slice::from_ref(&mine),
        );
        let got = p.town.wait(call);
        if got.got.is_reply() {
            break;
        }
        assert_eq!(no(&got), ("overloaded", Outcome::Refused));
        assert_eq!(p.live(A), 1);
        p.town.run_for(300 * MS);
    }
    assert!(tries > 1);
    for call in busy {
        p.town.wait(call);
    }
    assert_eq!(p.town.held()[A].exports, 1);
    // Once more, though it ran. The manager takes nothing of this one.
    let kept = p.kept(B);
    let call = p.town.pass(p.far, does::KEEP, id, until, &[0], &[mine]);
    let got = p.town.wait(call);
    assert!(got.got.replayed);
    p.town.run_for(SECOND);
    let h = p.town.held();
    assert_eq!((h[A].exports, h[B].imports, h[B].proxies), (1, 1, 1));
    p.ok(kept, does::NEW, 0, &[]);
    p.town.close(B, &Thing::Proxy(kept.badge));
    p.town.run_for(SECOND);
    assert_eq!((p.live(A), p.town.held()[A].exports), (0, 0));
    for grant in 2..5 {
        p.town.end_grant(A, grant);
    }
    p.end(&[0, 1]);
}

#[test]
fn an_answer_with_sessions_is_lost() {
    let mut p = Pair::new(8);
    let id = p.town.fresh();
    let until = p.town.now() + 40 * SECOND;
    let first = p.town.send(p.far, does::NEW, id, until, &[2]);
    p.town.leave(p.far, first, false);
    p.town.run_for(2 * SECOND);
    assert_eq!(p.live(B), 3);
    // The client asks again, and gets the sessions of the first time.
    let again = p.town.send(p.far, does::NEW, id, until, &[2]);
    let got = p.town.wait(again);
    assert!(got.got.replayed);
    assert_eq!((got.caps.len(), p.live(B)), (2, 3));
    let h = p.town.held();
    assert_eq!((h[A].imports, h[B].exports), (3, 3));
    for s in &got.caps {
        p.town.close(A, s);
    }
    // One that nobody asks for again is given back.
    let call = p
        .town
        .send(p.far, does::NEW, [8; 16], p.town.now() + 5 * SECOND, &[1]);
    p.town.leave(p.far, call, false);
    p.end(&[0, 1]);
}

/// The connection ends while a call with a session is at the other node.
/// Nobody knows whose it is, so it ends. If only the answer is late, the other
/// node's manager has it, whatever the client was told.
#[test]
fn a_call_with_a_session_is_lost() {
    for (restarts, after, longer) in [
        (false, 50 * MS, 60),
        (true, 50 * MS, 60),
        (false, 2 * MS, 60),
        (false, 50 * MS, 0),
    ] {
        let mut p = Pair::new(9);
        p.hubs[B].borrow_mut().takes = 100 * MS;
        let mine = p.own(A);
        let call = p.start(p.far, does::KEEP, 0, &[mine]);
        p.town.run_for(after);
        p.town.net.cut.insert((A, B));
        if restarts {
            p.town.restart(B);
            p.hubs[B].borrow_mut().kept.clear();
        }
        let got = p.town.wait(call);
        assert_eq!(no(&got).1, Outcome::Indeterminate);
        p.town.run_for(longer * SECOND);
        p.town.net.cut.clear();
        p.town.run_for(200 * SECOND);
        if longer == 0 {
            let kept = p.kept(B);
            p.ok(kept, does::NEW, 0, &[]);
            p.town.close(B, &Thing::Proxy(kept.badge));
            p.town.run_for(SECOND);
        }
        // The session that it called on is still there, unless B is new or has
        // given A up.
        let has = usize::from(longer == 0);
        assert_eq!((p.live(A), p.live(B)), (0, has), "{restarts}");
        let h = p.town.held();
        assert_eq!((h[A].exports, h[B].imports, h[B].proxies), (0, 0, 0));
    }
}

/// A client that would wait for an hour has a call cut. Its session doesn't
/// stay for that long, since no repeat is sent after a minute.
#[test]
fn a_lost_session_of_a_patient_client() {
    let mut p = Pair::new(27);
    p.hubs[B].borrow_mut().takes = 100 * MS;
    let mine = p.own(A);
    let (id, until) = (p.town.fresh(), p.town.now() + 3600 * SECOND);
    let call = p.town.pass(p.far, does::KEEP, id, until, &[0], &[mine]);
    p.town.run_for(50 * MS);
    p.town.leave(p.far, call, true);
    p.town.run_for(55 * SECOND);
    assert_eq!(p.live(A), 1);
    p.town.run_for(7 * SECOND);
    assert_eq!((p.live(A), p.town.held()[A].exports), (0, 0));
    p.hubs[B].borrow_mut().kept.clear();
    p.town.run_for(3600 * SECOND);
    p.end(&[0, 1]);
}

/// A client that shares its session keeps its own badge as it was.
#[test]
fn a_client_that_shares_its_session() {
    let mut p = Pair::new(10);
    let mine = p.own(A);
    let Thing::Manager(_, own) = mine else {
        panic!()
    };
    // What its runtime does for a session that is shared: a badge to give
    // away.
    let shared = p.own(A);
    p.ok(p.far, does::KEEP, 0, &[shared]);
    assert_eq!(p.hubs[A].borrow().badges[&own.0], None);
    let got = p.town.at_home(A, &mine, does::LOCAL, &[0]).unwrap();
    assert!(got.is_reply());
    p.town.close(B, &Thing::Proxy(p.kept(B).badge));
    p.town.run_for(SECOND);
    let got = p.town.at_home(A, &mine, does::LOCAL, &[0]).unwrap();
    assert!(got.is_reply());
    p.end(&[1, 1]);
}

// ---- What can't go ------------------------------------------------------------------

/// An endpoint that nobody serves holds one worker, for 2 s, and never all.
#[test]
fn a_session_that_nobody_serves() {
    let mut p = Pair::new(11);
    let nobody = Thing::Manager(99, aspis_call::testing::port::Cap(1));
    let mine = p.own(A);
    let from = p.town.now();
    let call = p.start(p.far, does::KEEP, 0, &[mine.clone(), nobody.clone()]);
    // The same client has no other worker, and there are two for all.
    let other = p.call(p.far, does::KEEP, 0, std::slice::from_ref(&mine));
    assert_eq!(no(&other), ("overloaded", Outcome::Refused));
    let mut far = Vec::new();
    for grant in 2..4 {
        let node = p.town.node(A, grant, B);
        far.push((grant, node));
    }
    p.town.run_for(100 * MS);
    let far: Vec<On> = far.into_iter().map(|(_, n)| p.town.bound(n, HUB)).collect();
    let second = p.start(far[0], does::KEEP, 0, std::slice::from_ref(&nobody));
    let third = p.call(far[1], does::KEEP, 0, std::slice::from_ref(&nobody));
    assert_eq!(no(&third), ("overloaded", Outcome::Refused));
    // Calls without sessions go on, both ways.
    p.ok(p.far, does::NEW, 0, &[]);
    for (call, place) in [(call, 1), (second, 0)] {
        let got = p.town.wait(call);
        assert_eq!(no(&got), (NOT_REMOTABLE, Outcome::Unreachable));
        // The detail is its position and an empty tail of 4 octets.
        let octets = &got.got.octets;
        assert_eq!(octets[octets.len() - 9], place, "{octets:?}");
        let took = got.at - from;
        assert!(took <= MARK + SECOND, "{took}");
    }
    assert_eq!(p.hubs[B].borrow().total(), 1);
    assert_eq!(p.live(A), 1);
    p.town.close(A, &mine);
    for grant in 2..4 {
        p.town.end_grant(A, grant);
    }
    p.end(&[0, 1]);
}

#[test]
fn a_manager_that_does_not_know_the_mark() {
    let mut p = Pair::new(12);
    let mine = p.own(A);
    for hub in &p.hubs {
        hub.borrow_mut().unknown = vec![0xFF09];
    }
    let got = p.call(p.far, does::KEEP, 0, std::slice::from_ref(&mine));
    assert_eq!(no(&got), (NOT_REMOTABLE, Outcome::Unreachable));
    assert_eq!((p.live(A), p.hubs[B].borrow().total()), (1, 0));
    // It ran, and what it gave is closed.
    let got = p.call(p.far, does::NEW, 3, &[]);
    assert_eq!(no(&got), (NOT_REMOTABLE, Outcome::Failed));
    assert_eq!((p.live(B), p.hubs[B].borrow().total()), (1, 1));
    // As is a session that comes with something that is none.
    p.hubs[B].borrow_mut().unknown.clear();
    let got = p.call(p.far, does::MIXED, 0, &[]);
    assert_eq!(no(&got), (NOT_REMOTABLE, Outcome::Failed));
    p.town.close(A, &mine);
    p.end(&[0, 1]);
}

#[test]
fn what_never_goes() {
    let mut p = Pair::new(13);
    let memory = Thing::Memory(Default::default());
    let mine = p.own(A);
    let bind = Thing::Proxy(p.node.badge);
    let far = p.far;
    for (on, passes) in [
        (far, vec![mine.clone(), memory]),
        (far, vec![bind]),
        // One that has ended.
        (far, vec![Thing::Proxy(9999)]),
        // Session 0 takes none.
        (p.node, vec![mine.clone()]),
    ] {
        let method = if on == far { does::KEEP } else { 1 };
        let got = p.call(on, method, 0, &passes);
        assert_eq!(
            no(&got),
            (NOT_REMOTABLE, Outcome::Unreachable),
            "{passes:?}"
        );
    }
    assert_eq!(p.hubs[A].borrow().exported, 0);
    assert_eq!(p.hubs[B].borrow().total(), 0);
    p.town.close(A, &mine);
    p.end(&[0, 1]);
}

#[test]
fn no_more_exports_than_there_is_room_for() {
    let mut p = Pair::new(14);
    let most = EXPORTS.most;
    for _ in 0..most {
        let mine = p.own(A);
        p.ok(p.far, does::KEEP, 0, &[mine]);
    }
    let mine = p.own(A);
    let got = p.call(p.far, does::KEEP, 0, std::slice::from_ref(&mine));
    assert_eq!(no(&got), ("resource_limit", Outcome::Refused));
    assert_eq!((p.live(A), p.town.held()[A].exports), (most + 1, most));
    p.town.close(A, &mine);
    // The answers have a limit too. What is over it is closed, since the
    // method has run.
    let mut has = 1;
    loop {
        let got = p.call(p.far, does::NEW, 3, &[]);
        if got.got.is_reply() {
            has += 3;
            continue;
        }
        assert_eq!(no(&got), ("no_memory", Outcome::Failed));
        break;
    }
    assert_eq!(
        has,
        IMPORTS.most.min(EXPORTS.most) / 3 * 3 + 1 - 3 * usize::from(most.is_multiple_of(3))
    );
    p.town.run_for(SECOND);
    assert_eq!(p.live(B), has);
    // And as soon as one goes there is room.
    let kept: Vec<_> = std::mem::take(&mut p.hubs[B].borrow_mut().kept);
    for k in kept {
        let callers::Arg::Other(thing) = k else {
            panic!()
        };
        p.town.close(B, &thing);
    }
    p.town.run_for(SECOND);
    assert_eq!((p.live(A), p.town.held()[A].exports), (0, 0));
    p.town.end_grant(A, 1);
    p.town.run_for(3 * SECOND);
    p.town.rest(&[0, 0]);
    assert_eq!(p.live(B), 0);
}

// ---- How they end ----------------------------------------------------------------------

#[test]
fn an_exports_manager_ends_it() {
    let mut p = Pair::new(15);
    let mine = p.own(A);
    p.ok(p.far, does::KEEP, 0, &[mine]);
    let kept = p.kept(B);
    p.hubs[A].borrow_mut().badges.clear();
    let got = p.call(kept, does::NEW, 0, &[]);
    assert_eq!(no(&got), ("session_ended", Outcome::Unreachable));
    p.town.run_for(SECOND);
    // The other node was told, and the badge is no more.
    assert!(!p.town.sides[B].desk.is_there(kept.badge));
    p.end(&[0, 1]);
}

#[test]
fn a_manager_with_others_sessions_ends() {
    let mut p = Pair::new(16);
    let mine = [p.own(A), p.own(A)];
    p.ok(p.far, does::KEEP, 0, &mine);
    assert_eq!(p.town.held()[B].proxies, 2);
    // What the program does when a manager has gone.
    p.town
        .end_grant(B, aspis_rpc::calls::grant_of_manager(THE_HUB));
    p.town.run_for(SECOND);
    assert_eq!((p.live(A), p.town.held()[B].proxies), (0, 0));
    p.end(&[0, 1]);
}

/// A session that a method returned through a badge that another node uses
/// keeps its answers for the full time, as one of a bind does.
#[test]
fn a_session_of_a_session_keeps_its_answers() {
    let mut town = Town::pair(17);
    let shop = town.shop(B, 1);
    let node = town.node(A, 1, B);
    let first = town.bound(node, COUNTER.id);
    let call = town.call(first, OPEN, Some(SECOND), &ask(how::REPLY, 0).octets());
    let got = town.wait(call);
    let second = On {
        side: A,
        badge: got.session.unwrap(),
    };
    let (id, until) = (town.fresh(), town.now() + 40 * SECOND);
    for replayed in [false, true] {
        let run = ask(how::REPLY, 1).octets();
        let call = town.send(second, RUN, id, until, &run);
        assert_eq!(town.wait(call).got.replayed, replayed);
        town.run_for(30 * SECOND);
    }
    assert_eq!(shop.borrow().ran(id), 1);
    town.end_grant(A, 1);
    town.run_for(3 * SECOND);
    town.rest(&[0, 0]);
    assert_eq!(shop.borrow().sessions(), 0);
}

#[test]
fn sessions_with_long_bodies() {
    let mut p = Pair::new(18);
    let mine = [p.own(A), p.own(A)];
    let id = p.town.fresh();
    let until = p.town.now() + 20 * SECOND;
    let call = p
        .town
        .pass(p.far, does::KEEP, id, until, &vec![0; 100_000], &mine);
    assert!(p.town.wait(call).got.is_reply());
    assert_eq!(p.hubs[B].borrow().kept.len(), 2);
    // They come back with a long answer.
    let got = p.call(p.far, does::LONG, 200, &[]);
    assert!(got.got.is_reply(), "{:?}", got.got.error);
    assert_eq!((got.got.body.len(), got.caps.len()), (200 * 1024, 2));
    for s in &got.caps {
        assert!(matches!(s, Thing::Manager(..)));
        p.town.close(A, s);
    }
    // With three, there is no place for the body's object.
    let mine = [p.own(A), p.own(A), p.own(A)];
    p.ok(p.far, does::KEEP, 0, &mine);
    let got = p.call(p.far, does::LONG, 200, &[]);
    assert_eq!(no(&got).1, Outcome::Indeterminate);
    p.end(&[0, 1]);
}

/// A request was lost on the way, and its client has been told that the time
/// is over, or has given it up. It doesn't come late: the manager may have
/// forgotten what it did for a repeat of it.
#[test]
fn a_request_that_nobody_waits_for_does_not_come_late() {
    for leaves in [true, false] {
        let mut p = Pair::new(20);
        p.town.net.cut.insert((A, B));
        let id = p.town.fresh();
        let until = p.town.now() + 5 * SECOND;
        let call = p.town.send(p.far, does::NEW, id, until, &[1]);
        p.town.run_for(SECOND);
        if leaves {
            p.town.leave(p.far, call, true);
        }
        p.town.run_for(5 * SECOND);
        assert!(!p.town.waits(call));
        p.town.net.cut.clear();
        p.end(&[0, 1]);
        assert_eq!(p.hubs[B].borrow().ran(id), 0, "{leaves}");
    }
}

/// Clients give up calls whose answers are long and bring sessions, at each
/// moment of such an answer. Nobody has the sessions then, and the calls after
/// those are answered: what nobody waits for takes nobody's place.
#[test]
fn long_answers_that_nobody_waits_for() {
    let mut waited = 0;
    for after in [0, 30, 60, 90, 120, 150, 200, 300] {
        for says in [true, false] {
            let mut p = Pair::new(19);
            let mine = [p.own(A), p.own(A)];
            p.ok(p.far, does::KEEP, 0, &mine);
            let theirs = [p.own(B), p.own(B)];
            for thing in theirs {
                let Thing::Manager(_, cap) = thing else {
                    panic!("{thing:?}")
                };
                p.hubs[B].borrow_mut().kept.push(callers::Arg::Own(cap));
            }
            let calls: Vec<Call> = (0..3)
                .map(|_| {
                    let call = p.start(p.far, does::LONG, 250, &[]);
                    p.town.run_for(MS);
                    call
                })
                .collect();
            p.town.run_for(after * MS);
            for call in calls {
                p.town.leave(p.far, call, says);
                // It may have come before.
                let got = p.town.answer(call).map(|a| a.caps.clone());
                waited += usize::from(got.is_none());
                for thing in got.into_iter().flatten() {
                    p.town.close(A, &thing);
                }
            }
            // The client that says nothing may ask again for 20 s.
            p.ok(p.far, does::NEW, 0, &[]);
            p.end(&[0, 1]);
        }
    }
    assert!(waited > 20, "{waited}");
}

// ---- Three nodes ------------------------------------------------------------------------

fn three(seed: u64) -> Pair {
    let mut net = World::new(seed);
    for i in 0..3 {
        net.add(who(i));
    }
    for (host, other) in [(A, B), (B, A), (B, C), (C, B)] {
        net.introduce(host, other);
    }
    Pair::of(Town::of(net, 3))
}

/// A session of A's goes to C by way of B, and C's calls on it come through
/// B. A and C don't even know where the other is.
#[test]
fn a_chain_over_three_nodes() {
    let mut p = three(19);
    let mine = p.own(A);
    p.ok(p.far, does::KEEP, 0, &[mine]);
    let at_b = p.kept(B);
    let node = p.town.node(B, 7, C);
    let far = p.town.bound(node, HUB);
    p.ok(far, does::KEEP, 0, &[Thing::Proxy(at_b.badge)]);
    let at_c = p.kept(C);
    // A's manager heard of B, and of nobody else.
    assert_eq!(p.hubs[A].borrow().exported, 1);
    let call = p.start(at_c, does::NEW, 1, &[]);
    let got = p.town.wait(call);
    assert_eq!((got.caps.len(), p.live(A)), (1, 2));
    assert_eq!(p.hubs[A].borrow().ran(call.id), 1);
    // The one that came is a chain as well.
    let Thing::Proxy(badge) = got.caps[0] else {
        panic!()
    };
    p.ok(On { side: C, badge }, does::NEW, 0, &[]);
    // C passes a session of its own to A through it, and gets it back.
    let of_c = p.own(C);
    p.ok(at_c, does::KEEP, 0, &[of_c]);
    let at_a = p.kept(A);
    p.ok(at_a, does::NEW, 0, &[]);
    let got = p.ok(at_c, does::BACK, 0, &[]);
    assert!(matches!(got[..], [Thing::Manager(..)]), "{got:?}");
    p.town.close(C, &got[0]);
    // The client at B that passed it on ends, and the chain doesn't.
    p.town.end_grant(B, 7);
    p.town.close(C, &Thing::Proxy(badge));
    p.town.run_for(SECOND);
    p.ok(at_c, does::NEW, 0, &[]);
    // C closes it, and so does everybody.
    p.town.close(C, &Thing::Proxy(at_c.badge));
    p.end(&[0, 1, 0]);
}

/// The first node's manager ends a session, and the last node hears of it.
#[test]
fn a_chain_ends_from_its_beginning() {
    let mut p = three(20);
    let mine = [p.own(A)];
    p.ok(p.far, does::KEEP, 0, &mine);
    let at_b = p.kept(B);
    let node = p.town.node(B, 7, C);
    let far = p.town.bound(node, HUB);
    p.ok(far, does::KEEP, 0, &[Thing::Proxy(at_b.badge)]);
    let at_c = p.kept(C);
    p.hubs[A].borrow_mut().badges.clear();
    let got = p.call(at_c, does::NEW, 0, &[]);
    assert_eq!(no(&got), ("session_ended", Outcome::Unreachable));
    p.town.run_for(SECOND);
    assert!(!p.town.sides[B].desk.is_there(at_b.badge));
    assert!(!p.town.sides[C].desk.is_there(at_c.badge));
    p.town.end_grant(B, 7);
    p.end(&[0, 1, 0]);
}

/// The client that passed on another node's session ends before the answer is
/// there. If the call ran, the session is the third node's, which uses it, as
/// it would be a moment later. If not, nobody has it.
#[test]
fn a_chain_whose_giver_ends() {
    for (method, stays) in [(does::KEEP, true), (does::REFUSE, false)] {
        let mut p = three(21);
        // A client at B has a session of each of the others.
        let node = p.town.node(B, 7, A);
        let first = p.town.bound(node, HUB);
        let node = p.town.node(B, 7, C);
        let far = p.town.bound(node, HUB);
        p.hubs[C].borrow_mut().takes = 500 * MS;
        p.start(far, method, 0, &[Thing::Proxy(first.badge)]);
        p.town.run_for(100 * MS);
        p.town.end_grant(B, 7);
        p.town.run_for(SECOND);
        p.hubs[C].borrow_mut().takes = MS;
        // Nobody waited for the answer, so A's stays for a while in any case.
        assert_eq!(p.live(A), 1);
        if stays {
            let at_c = p.kept(C);
            p.ok(at_c, does::NEW, 0, &[]);
            p.town.run_for(100 * SECOND);
            p.ok(at_c, does::NEW, 0, &[]);
            p.town.close(C, &Thing::Proxy(at_c.badge));
        }
        p.town.run_for(25 * SECOND);
        assert_eq!(p.live(A), 0);
        p.end(&[0, 1, 0]);
    }
}

/// The last node's client gives a call up, and the first node's manager hears
/// of it.
#[test]
fn a_cancel_goes_along_a_chain() {
    let mut p = three(22);
    let mine = p.own(A);
    p.ok(p.far, does::KEEP, 0, &[mine]);
    let at_b = p.kept(B);
    let node = p.town.node(B, 7, C);
    let far = p.town.bound(node, HUB);
    p.ok(far, does::KEEP, 0, &[Thing::Proxy(at_b.badge)]);
    let at_c = p.kept(C);
    p.hubs[A].borrow_mut().takes = 3 * SECOND;
    let call = p.start(at_c, does::NEW, 0, &[]);
    p.town.run_for(100 * MS);
    p.town.leave(at_c, call, true);
    p.town.run_for(100 * MS);
    assert_eq!(p.hubs[A].borrow().canceled, [call.id]);
    // Only the manager's own node still waits for it.
    let workers = p.town.held().iter().map(|h| h.workers).collect::<Vec<_>>();
    assert_eq!(workers, [1, 0, 0]);
    p.town.run_for(3 * SECOND);
    p.town.close(C, &Thing::Proxy(at_c.badge));
    p.town.end_grant(B, 7);
    p.end(&[0, 1, 0]);
}

/// A client asks again for the answer to a call that passed a session, which
/// the manager has closed in the meantime.
#[test]
fn a_repeat_whose_session_is_closed() {
    for method in [does::KEEP, does::DROP] {
        let mut p = Pair::new(23);
        let mine = [p.own(A), p.own(A)];
        let id = p.town.fresh();
        let until = p.town.now() + 40 * SECOND;
        let first = p.town.pass(p.far, method, id, until, &[5], &mine);
        p.town.leave(p.far, first, false);
        p.town.run_for(2 * SECOND);
        assert_eq!(p.hubs[B].borrow().ran(id), 1);
        let left = if method == does::KEEP { 2 } else { 0 };
        assert_eq!(p.live(A), left);
        for _ in 0..2 {
            let again = p.town.pass(p.far, method, id, until, &[5], &mine);
            let got = p.town.wait(again);
            assert!(got.got.is_reply(), "{method}: {:?}", got.got.error);
            assert!(got.got.replayed);
            assert_eq!(p.hubs[B].borrow().ran(id), 1);
            p.town.run_for(SECOND);
            let h = p.town.held();
            assert_eq!((h[A].exports, h[B].imports), (left, left));
            if method == does::DROP {
                // The client has the answer, so its ID is spent.
                break;
            }
        }
        let kept = std::mem::take(&mut p.hubs[B].borrow_mut().kept);
        for k in kept {
            let callers::Arg::Other(thing) = k else {
                panic!("{k:?}")
            };
            p.town.close(B, &thing);
        }
        p.end(&[0, 1]);
    }
}

/// A manager doesn't answer for a while, and what it is to close stays open.
/// It is asked again until it does.
#[test]
fn a_manager_that_closes_nothing_for_a_while() {
    let mut p = Pair::new(24);
    p.hubs[A].borrow_mut().silent.push(0xFF04);
    for _ in 0..12 {
        let mine = p.own(A);
        p.ok(p.far, does::DROP, 0, &[mine]);
        p.town.run_for(2 * SECOND);
    }
    p.town.run_for(10 * SECOND);
    assert_eq!(p.live(A), 12);
    let h = p.town.held()[A];
    assert_eq!((h.exports, h.closing + h.workers), (0, 12));
    // It takes one worker at most, so the others work.
    for _ in 0..100 {
        p.town.run_for(200 * MS);
        assert!(p.town.held()[A].workers <= 1);
    }
    p.hubs[A].borrow_mut().silent.clear();
    p.town.run_for(70 * SECOND);
    assert_eq!((p.live(A), p.town.held()[A].closing), (0, 0));
    p.end(&[0, 1]);
}

/// There is an end to what is kept for one that never answers.
#[test]
fn a_manager_that_closes_nothing() {
    let mut p = Pair::new(25);
    p.hubs[A].borrow_mut().silent.push(0xFF04);
    for _ in 0..UNCLOSED + 20 {
        let mine = p.own(A);
        p.ok(p.far, does::DROP, 0, &[mine]);
        p.town.run_for(500 * MS);
    }
    p.town.run_for(30 * SECOND);
    let h = p.town.held()[A];
    assert!(h.closing + h.workers <= UNCLOSED + 1, "{h:?}");
    p.hubs[A].borrow_mut().silent.clear();
    p.town.run_for(200 * SECOND);
    let left = p.live(A);
    assert!((1..=20).contains(&left), "{left}");
    p.end(&[left, 1]);
}
