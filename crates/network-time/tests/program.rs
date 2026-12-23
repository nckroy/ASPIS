// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program's loop on the fake kernel, with a network server that carries
//! nothing: what it does while something is gone, and that each turn and
//! each wait has an end. `fuzz/nts-peer` has it ask real servers.

mod common;
#[path = "common/net.rs"]
mod net;

use aspis_call::protocol::ProtocolMethod;
use aspis_interfaces::aspis::net::udp::v1 as udp;
use aspis_interfaces::aspis::time::control::v1::types::NetworkState as N;
use aspis_network_time::{LEAST_WAIT, LONGEST_WAIT, LOOK_ASKING, LOOK_IDLE, SEED_MS, TURN};
use aspis_nts::round::{FIRST_DELAY, FRESH_AGAIN};
use aspis_public_cert::servers::SERVERS;
use aspis_session::testing::{Node, Op};
use common::clocks::{MS, S};
use common::host::Hosted;
use common::{Real, Rig, entropy, keeper};
use net::{Lie, Net, RESOLVER};

struct World {
    rig: Rig,
    net: Hosted<Net>,
    /// How many turns there were.
    turns: u32,
    /// Each call's own end is looked at too. The entropy service must not be
    /// asked then: it has time of its own.
    strict: bool,
}

/// In counts.
const fn counts(nanos: u64) -> u64 {
    nanos.div_ceil(MS)
}

impl World {
    fn new() -> World {
        let node = Node::new();
        let mut net = net::start(&node);
        let rig = Rig::new(&node, |k, slots| {
            for slot in slots {
                net.grant(udp::ID, (k, slot));
            }
        });
        World {
            rig,
            net,
            turns: 0,
            strict: false,
        }
    }

    fn program(&self) -> Real {
        self.rig.program(&SERVERS, None)
    }

    /// One turn, which doesn't wait but for its servers, and then its wait.
    fn step(&mut self, program: &mut Real) {
        let start = self.rig.now();
        let wait = program.turn();
        self.turns += 1;
        let took = self.rig.now() - start;
        if self.strict {
            // The model of a slow server goes on with a call that was given
            // up, so here the time that a turn took says little.
            self.check_calls(start + counts(TURN));
        } else {
            assert!(took <= counts(TURN) + SEED_MS, "a turn of {took}");
        }
        let now = self.rig.now();
        let look = if program.asks() {
            LOOK_ASKING
        } else {
            LOOK_IDLE
        };
        assert!(wait.until >= now + counts(LEAST_WAIT));
        assert!(wait.until <= now + counts(look), "it waits too long");
        assert!(program.wait(wait));
        assert!(self.rig.now() <= wait.until);
    }

    /// No call of this turn may be answered after `end`, but for the closes
    /// of sessions, which have a second of their own.
    fn check_calls(&self, end: u64) {
        for op in self.rig.own.k.take_ops() {
            let Op::Call(sent) = op else { continue };
            if sent.method() != ProtocolMethod::SessionClose as u16 {
                let deadline = sent.deadline.expect("an end");
                assert!(deadline <= end, "{} after its turn", deadline - end);
            }
        }
    }

    fn run(&mut self, program: &mut Real, time: u64) {
        let end = self.rig.now() + counts(time);
        while self.rig.now() < end {
            self.step(program);
        }
    }

    /// Runs until `done`, for a minute at most.
    fn until(&mut self, program: &mut Real, mut done: impl FnMut(&World) -> bool) {
        let end = self.rig.now() + 60_000;
        while !done(self) {
            assert!(
                self.rig.now() < end,
                "it never comes: {:?}",
                self.rig.lines()
            );
            self.step(program);
        }
    }

    fn said(&self) -> Vec<N> {
        self.rig.time.service.borrow().said.clone()
    }

    fn sent(&self) -> usize {
        self.net.service.borrow().sent.len()
    }

    fn count(&self, call: &str) -> usize {
        self.net.service.borrow().count(call)
    }

    fn has_line(&self, part: &str) -> usize {
        let lines = self.rig.lines();
        lines.iter().filter(|l| l.contains(part)).count()
    }

    fn end(self, program: Real) {
        drop(program);
        self.rig.check();
    }
}

/// With `servers=none` nobody is asked, no session is bound but the time
/// service's, and that is told once in each of its runs.
#[test]
fn nobody_is_asked() {
    let mut w = World::new();
    let mut p = w.rig.program(&SERVERS, Some(b"none"));
    w.run(&mut p, 60 * S);
    assert_eq!(w.said(), [N::OFF]);
    keeper::restart(&w.rig.time, false);
    w.run(&mut p, 60 * S);
    assert_eq!(w.said(), [N::OFF, N::OFF]);
    assert_eq!(w.net.service.borrow().calls, [""; 0]);
    assert_eq!(*w.rig.entropy.c.asked.borrow(), []);
    assert!(w.turns < 40, "{} turns", w.turns);
    let lines = w.rig.lines();
    assert_eq!(
        lines,
        [
            "the time isn't asked for: servers=none",
            "the time service is there",
            "there is no session with the time service",
            "the time service is there"
        ]
    );
    w.end(p);
}

#[test]
fn a_setting_that_isnt_known() {
    for value in [&b""[..], b"None", b"none ", b"[2001:db8::1]"] {
        let mut w = World::new();
        let mut p = w.rig.program(&SERVERS, Some(value));
        w.until(&mut p, |w| w.sent() > 0);
        assert!(w.rig.lines()[0].starts_with("`servers` has a value"));
        assert_eq!(w.said(), [N::TRYING]);
        w.end(p);
    }
}

/// The first question goes to the name server that the network has.
#[test]
fn it_begins_with_a_name() {
    let mut w = World::new();
    let mut p = w.program();
    w.until(&mut p, |w| w.sent() > 0);
    assert!(w.rig.now() < 2_000, "it began at {}", w.rig.now());
    assert_eq!(w.net.service.borrow().sent, [(RESOLVER, 53)]);
    assert_eq!(w.said(), [N::TRYING]);
    // Nobody answers, and a round is over in its time.
    w.run(&mut p, 300 * S);
    assert_eq!(w.said()[..2], [N::TRYING, N::NO_ANSWER]);
    assert!(w.has_line("no name server gave an address for it") >= 3);
    assert!(w.turns < 1_500, "{} turns", w.turns);
    w.end(p);
}

/// Every server of the node hangs, or is gone. The program tries again and
/// again, more and more seldom, and never goes round without a pause.
#[test]
fn everything_is_gone() {
    for hangs in [true, false] {
        let mut w = World::new();
        let mut p = w.program();
        w.net.hangs();
        w.rig.time.hangs();
        w.rig.entropy.stops();
        if !hangs {
            // Its own capabilities of them are gone.
            let g = w.rig.grants;
            for slot in [g.datagrams, g.segments, g.time, g.control, g.entropy] {
                use aspis_session::Kernel;
                assert!(w.rig.own.k.delete(slot));
            }
        }
        w.run(&mut p, 600 * S);
        let least = 600 * S / (LONGEST_WAIT + TURN);
        assert!(u64::from(w.turns) >= least, "{} turns", w.turns);
        assert!(w.turns < 400, "{} turns", w.turns);
        assert_eq!(w.rig.lines().len(), 2, "{:?}", w.rig.lines());
        assert_eq!(w.said(), []);
        if hangs {
            // They are back, and all goes on.
            w.net.answers();
            w.rig.time.answers();
            w.rig.entropy.answers();
            w.until(&mut p, |w| w.sent() > 0);
            assert_eq!(w.said(), [N::NO_ADDRESS, N::TRYING]);
        }
        w.end(p);
    }
}

/// Without random numbers no round starts, and nobody is asked.
#[test]
fn no_random_numbers() {
    // The service has no seed itself, it hangs, or there is a restore while
    // each answer is on its way.
    for case in ["no seed", "hangs", "restores"] {
        let mut w = World::new();
        let mut p = w.program();
        match case {
            "no seed" => w.rig.entropy.c.open.set(false),
            "hangs" => w.rig.entropy.stops(),
            _ => w.rig.entropy.c.unsteady.set(true),
        }
        w.run(&mut p, 60 * S);
        assert_eq!((w.sent(), w.said()), (0, vec![]), "{case}");
        let asked = w.rig.entropy.c.count(entropy::Asked::Generate) as u64;
        assert!(asked <= 2 * (60 * S / FRESH_AGAIN + 1), "{case}: {asked}");
        assert_eq!(w.has_line("without random numbers"), 1, "{case}");
        match case {
            "no seed" => w.rig.entropy.c.open.set(true),
            "hangs" => w.rig.entropy.answers(),
            _ => w.rig.entropy.c.unsteady.set(false),
        }
        w.until(&mut p, |w| w.sent() > 0);
        assert_eq!(w.said(), [N::TRYING], "{case}");
        assert_eq!(w.has_line("random numbers again"), 1, "{case}");
        w.end(p);
    }
}

/// A restore in the middle of a round: nothing goes out any more, and the
/// next round has another seed. The end of the entropy service counts as
/// one, since a restore would no longer show.
#[test]
fn a_restore_ends_the_round() {
    for gone in [false, true] {
        let mut w = World::new();
        let mut p = w.program();
        w.until(&mut p, |w| w.sent() > 0);
        let drawn = w.rig.entropy.c.drawn.get();
        assert_eq!(drawn, 1, "one seed for one round");
        if gone {
            w.rig.entropy.starts_again();
        } else {
            w.rig.entropy.c.restore();
        }
        let (sent, now) = (w.sent(), w.rig.now());
        w.step(&mut p);
        assert!(!p.asks());
        assert_eq!(w.has_line("the machine was restored"), 1);
        // The service gives nothing before it has reseeded.
        if !gone {
            w.run(&mut p, 20 * S);
            assert_eq!(w.sent(), sent);
            w.rig.entropy.c.reseed();
        }
        w.until(&mut p, |w| w.sent() > sent);
        assert!(w.rig.now() >= now + counts(FIRST_DELAY));
        // The first one of a new session is thrown away.
        assert_eq!(w.rig.entropy.c.drawn.get(), 2);
        assert_eq!(w.has_line("without random"), usize::from(!gone));
        assert_eq!(w.said(), [N::TRYING]);
        w.end(p);
    }
}

/// A restore in the middle of a turn, between the round's seed and its first
/// packet, which doesn't go out.
#[test]
fn a_restore_before_the_first_packet() {
    let mut w = World::new();
    let mut p = w.program();
    // The first flow is there before a round is.
    let c = w.rig.entropy.c.clone();
    let act = Box::new(move || c.restore());
    *w.rig.did.at_map.borrow_mut() = Some((2, act));
    w.until(&mut p, |w| w.rig.did.maps.get() == 2);
    assert_eq!(w.rig.entropy.c.drawn.get(), 1, "the round had its seed");
    assert_eq!((w.sent(), p.asks()), (0, false));
    assert_eq!(w.has_line("the machine was restored"), 1);
    // The service notices at its next request, and has to reseed.
    w.run(&mut p, 20 * S);
    assert_eq!(w.sent(), 0);
    w.rig.entropy.c.reseed();
    w.until(&mut p, |w| w.sent() > 0);
    w.end(p);
}

/// The network server starts again in the middle of a round. The round is
/// dropped, and that isn't any time server's fault.
#[test]
fn the_network_server_starts_again() {
    let mut w = World::new();
    let mut p = w.program();
    w.until(&mut p, |w| w.sent() > 0);
    net::restart(&w.net);
    let sent = w.sent();
    w.step(&mut p);
    assert!(!p.asks());
    assert_eq!(w.said(), [N::TRYING, N::NO_ADDRESS]);
    w.until(&mut p, |w| w.sent() > sent);
    assert_eq!(w.said(), [N::TRYING, N::NO_ADDRESS, N::TRYING]);
    assert_eq!(w.has_line("no time from"), 0);
    // One that starts again and again isn't bound without end.
    let opens = w.count("open");
    let end = w.rig.now() + 600_000;
    while w.rig.now() < end {
        net::restart(&w.net);
        w.run(&mut p, S);
    }
    let opens = w.count("open") - opens;
    // One for a session, and one for the question that it asks.
    let most = 2 * (600 * S / LONGEST_WAIT + 8);
    assert!(opens as u64 <= most, "{opens} in ten minutes");
    assert_eq!(w.has_line("no time from"), 0);
    w.end(p);
}

/// The node gets its address late, and is asked for nothing before.
#[test]
fn an_address_that_comes_late() {
    let mut w = World::new();
    w.net.service.borrow_mut().usable = false;
    let mut p = w.program();
    w.run(&mut p, 20 * S);
    assert_eq!((w.sent(), w.said()), (0, vec![N::NO_ADDRESS]));
    let net = w.net.service.clone();
    let now = w.rig.now();
    w.rig.node.at(now + 1_234, move || {
        let mut net = net.borrow_mut();
        net.usable = true;
        net.moves();
    });
    w.until(&mut p, |w| w.sent() > 0);
    let late = w.rig.now() - now - 1_234;
    assert!(late <= 1, "it isn't woken by the change");
    w.end(p);
}

/// No route: the network's fault, and not a server's. It is told so, and
/// the next look is later.
#[test]
fn no_route() {
    let mut w = World::new();
    w.net.service.borrow_mut().lie = Some(Lie::NoRoute);
    let mut p = w.program();
    w.run(&mut p, 100 * S);
    let said = w.said();
    assert_eq!(said[..2], [N::TRYING, N::NO_ADDRESS]);
    assert!((6..=10).contains(&said.len()), "{said:?}");
    assert_eq!(w.has_line("no time from"), 0, "{:?}", w.rig.lines());
    w.net.service.borrow_mut().lie = None;
    w.until(&mut p, |w| w.said().len() > said.len());
    w.run(&mut p, 5 * S);
    assert_eq!(w.said().last(), Some(&N::TRYING));
    w.end(p);
}

/// A network server that breaks the rules of its interface is dropped, and
/// tried again more and more seldom. Nothing it says ends the program.
#[test]
fn a_network_server_that_lies() {
    for (lie, dropped) in [
        (Lie::Slots(0, 32), true),
        (Lie::Slots(32, 0), true),
        (Lie::Slots(65, 1), true),
        (Lie::Slots(u16::MAX, u16::MAX), true),
        // The memory is shorter than this.
        (Lie::Slots(64, 64), true),
        (Lie::Came(&[32], 10), true),
        (Lie::Came(&[u16::MAX], 10), true),
        (Lie::Came(&[3, 4, 3], 10), true),
        (Lie::Came(&[3], 2_049), true),
        (Lie::Freed(&[31]), true),
        (Lie::Freed(&[64]), true),
        // It never had this one.
        (Lie::Freed(&[33]), true),
        (Lie::NoResults, false),
        (Lie::Result, false),
    ] {
        let mut w = World::new();
        w.net.service.borrow_mut().lie = Some(lie);
        let mut p = w.program();
        w.run(&mut p, 100 * S);
        let lost = w.has_line("no session with the network's server");
        assert_eq!(lost > 0, dropped, "{lie:?}: {:?}", w.rig.lines());
        if dropped {
            let opens = w.count("open");
            assert!((8..=60).contains(&opens), "{lie:?}: {opens} times");
        }
        assert!(w.turns < 500, "{lie:?}: {} turns", w.turns);
        w.net.service.borrow_mut().lie = None;
        let sent = w.sent();
        w.until(&mut p, |w| w.sent() > sent);
        w.end(p);
    }
}

/// Packets without end, which are nobody's answer. A turn takes 32 of them,
/// and there is a pause after each, in which others have the processor.
#[test]
fn packets_without_end() {
    for lie in [Lie::Came(&[0, 1, 2], 2_048), Lie::Came(&[31], 0)] {
        let mut w = World::new();
        w.net.service.borrow_mut().lie = Some(lie);
        let mut p = w.program();
        w.run(&mut p, S / 4);
        assert!(p.asks());
        assert!((200..=260).contains(&w.turns), "{lie:?}: {}", w.turns);
        let receives = w.count("receive");
        assert!(receives <= 32 * 260, "{lie:?}: {receives}");
        w.net.service.borrow_mut().lie = None;
        let turns = w.turns;
        w.run(&mut p, S);
        assert!(w.turns - turns < 10, "it rests again");
        w.end(p);
    }
}

/// Servers that answer each call just before the program would drop them.
/// One turn makes dozens of calls, and all of them end with the turn.
#[test]
fn servers_that_are_slow() {
    const SLOW: u64 = 4_000;
    // Packets that keep coming, to somebody who waits for one.
    let mut w = World::new();
    let mut p = w.program();
    w.until(&mut p, |w| w.sent() > 0);
    w.net.service.borrow_mut().lie = Some(Lie::Came(&[0], 100));
    w.net.slow.set(SLOW);
    w.rig.own.k.take_ops();
    w.strict = true;
    // Each such turn loses its sessions. The server has room for few, and hears
    // of their close once it is quick again, when it refuses a new one.
    let receives = w.count("receive");
    let gone = "no session with the network's server";
    w.until(&mut p, |w| w.has_line(gone) == 1);
    assert!(w.count("receive") - receives >= 2);
    w.run(&mut p, 600 * S);
    w.net.service.borrow_mut().lie = None;
    w.net.slow.set(0);
    w.strict = false;
    let sent = w.sent();
    w.until(&mut p, |w| w.sent() > sent);
    w.end(p);

    // The time service, which is to be told something once it is back.
    let mut w = World::new();
    w.net.service.borrow_mut().usable = false;
    let mut p = w.program();
    w.run(&mut p, 10 * S);
    assert_eq!(w.said(), [N::NO_ADDRESS]);
    keeper::restart(&w.rig.time, false);
    w.rig.time.slow.set(SLOW);
    w.rig.own.k.take_ops();
    w.strict = true;
    let gone = "no session with the time service";
    w.until(&mut p, |w| w.has_line(gone) == 1);
    w.step(&mut p);
    w.rig.time.slow.set(0);
    let said = w.said().len();
    w.until(&mut p, |w| w.said().len() > said);
    w.end(p);
}

/// The flow's memory can't be mapped, as when the process has no room.
#[test]
fn memory_that_isnt_mapped() {
    let mut w = World::new();
    w.rig.did.no_maps.set(true);
    let mut p = w.program();
    w.run(&mut p, 60 * S);
    assert_eq!(w.sent(), 0);
    w.rig.did.no_maps.set(false);
    w.until(&mut p, |w| w.sent() > 0);
    w.end(p);
}

/// The time service goes while nobody asks anything of it, and is told what
/// it doesn't know once it is back.
#[test]
fn the_time_service_starts_again() {
    let mut w = World::new();
    w.net.service.borrow_mut().usable = false;
    let mut p = w.program();
    w.run(&mut p, 10 * S);
    assert_eq!(w.said(), [N::NO_ADDRESS]);
    for n in 2..5 {
        keeper::restart(&w.rig.time, false);
        w.run(&mut p, 30 * S);
        assert_eq!(w.said(), vec![N::NO_ADDRESS; n]);
    }
    assert_eq!(w.has_line("the time service is there"), 4);
    w.end(p);
}

/// `run` ends when the thread is canceled, wherever it waits.
#[test]
fn canceled() {
    for usable in [true, false] {
        for after in [500, 2_500, 7_000] {
            let w = World::new();
            w.net.service.borrow_mut().usable = usable;
            let mut p = w.program();
            let k = w.rig.own.k.clone();
            let at = w.rig.now() + after;
            w.rig.node.at(at, move || k.cancel());
            p.run();
            assert_eq!(w.rig.now(), at);
            w.end(p);
        }
    }
}
