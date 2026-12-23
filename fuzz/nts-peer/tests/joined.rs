// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program asks five time servers over the node's own network server,
//! and the node gets its date, or gets none (C34c).

mod common;

use aspis_interfaces::aspis::time::control::v1::types::NetworkState as N;
use aspis_nts::ke::Aead;
use aspis_time::clock::NotAgreed;
use common::node::clocks::{DAY, MS, S, runs};
use common::node::keeper;
use common::{HEAP, NAMES, ROOTS, World, ip, quiet};
use nts_peer::server::{Plan, STOPS, Stops, TRICKS, Trick};
use nts_peer::tls::turn;

const HOUR: i128 = 3_600 * S as i128;
/// The most counts that a round takes.
const ROUND: u64 = 240_000;

fn dead(p: &mut Plan) {
    p.stops = Stops::Dead;
}

fn an_hour_ahead(p: &mut Plan) {
    p.wrong = HOUR;
}

/// All five are right, and three of them are enough.
#[test]
fn three_agree() {
    let _turn = turn();
    let mut w = World::new(1);
    let mut p = w.program();
    assert!(w.go_for_a_date(&mut p, ROUND));
    w.is_right();
    assert_eq!(w.order.len(), 3, "it asks no more than it needs");
    for n in w.order.clone() {
        let did = w.servers[n].did;
        assert_eq!((did.connections, did.keys), (1, 1));
        assert!(did.questions >= 1);
    }
    assert_eq!(w.said(), [N::NO_ADDRESS, N::TRYING]);
    assert_eq!(w.lines("the servers agree, and the clock is set"), 1);
    println!(
        "a date after {} ms, with {} turns of the program, {} of the world and \
         {} KiB of heap",
        w.now(),
        w.turns,
        w.steps,
        quiet::most() / 1_024
    );
    // Now it leaves them alone.
    let connections = w.connections();
    assert!(!w.go(&mut p, 300_000, |w| w.connections() > connections));
    w.end(p);
}

/// The first server lies by an hour, and the second says nothing at all,
/// whichever they are.
#[test]
fn the_first_lies_and_the_second_is_silent() {
    let _turn = turn();
    for seed in 0..5 {
        let mut w = World::new(seed);
        w.fates = vec![an_hour_ahead, dead];
        let mut p = w.program();
        assert!(w.go_for_a_date(&mut p, ROUND));
        w.is_right();
        assert_eq!(w.order.len(), 5);
        let liar = NAMES[w.order[0]];
        assert_eq!(w.lines(&format!("{liar} (a test) gave a time that")), 1);
        w.end(p);
    }
}

/// Two that agree on a false time are too few.
#[test]
fn two_liars() {
    let _turn = turn();
    for seed in 0..5 {
        for wrong in [an_hour_ahead, |p: &mut Plan| p.wrong = -20 * HOUR] {
            let mut w = World::new(seed);
            w.fates = vec![wrong; 2];
            let mut p = w.program();
            assert!(w.go_for_a_date(&mut p, ROUND));
            w.is_right();
            w.end(p);
        }
    }
}

/// All three under one root agree on a false time. The other two are right.
/// There is no date.
#[test]
fn three_liars_under_one_root() {
    let _turn = turn();
    let mut w = World::new(1);
    for s in &mut w.servers {
        if s.plan.root == ROOTS[0] {
            s.plan.wrong = HOUR;
        }
    }
    let mut p = w.program();
    assert!(!w.go_for_a_date(&mut p, 3 * ROUND));
    w.has_no_date();
    assert_eq!(w.rig.time.service.borrow().handed, []);
    assert_eq!(w.said()[1..3], [N::TRYING, N::DISAGREE]);
    assert!(w.lines("all vouched for by one certificate authority") > 0);
    w.end(p);
}

/// Without a router there is no address and no question. Once there is one,
/// the date comes.
#[test]
fn a_router_that_comes_late() {
    let _turn = turn();
    let mut w = World::new(1);
    w.ip.peer.routes = false;
    let mut p = w.program();
    assert!(!w.go_for_a_date(&mut p, 120_000));
    w.has_no_date();
    assert_eq!((w.order.len(), w.said()), (0, vec![N::NO_ADDRESS]));
    w.ip.peer.routes = true;
    w.ip.announce();
    let now = w.now();
    assert!(w.go_for_a_date(&mut p, ROUND));
    assert!(w.now() - now < 30_000, "{} ms", w.now() - now);
    w.is_right();
    w.end(p);
}

/// The name server gives a neighbor's address for a name, or the node's own.
/// The network server lets nothing go there, and the others are asked.
#[test]
fn a_name_server_that_lies() {
    let _turn = turn();
    for whose in ["a neighbor's", "its own"] {
        for lies in [2, 5] {
            let mut w = World::new(1);
            let mut p = w.program();
            assert!(!w.go(&mut p, 60_000, |w| w.ip.is_usable()) || w.order.is_empty());
            let false_one = match whose {
                "a neighbor's" => ip::NEAR,
                _ => w.ip.address(),
            };
            for name in w.names.iter_mut().take(lies) {
                *name = vec![false_one];
            }
            let looks = w.ip.peer.solicitations;
            let came = w.go_for_a_date(&mut p, ROUND);
            assert_eq!(came, lies == 2, "{whose}, {lies}");
            if came {
                w.is_right();
            } else {
                w.has_no_date();
                assert_eq!(w.connections(), 0);
                // Not even the neighbor's card was asked for: only the
                // router's, now and then.
                assert!(w.ip.peer.solicitations - looks < 40);
            }
            assert_eq!(w.got, []);
            assert!(w.lines("there is no way to its address") > 0);
            w.end(p);
        }
    }
}

/// The operator's name servers, of which one is on the link and answers
/// nothing.
fn one_is_dead(w: &World, dead_first: bool) {
    let mut both = [Some(common::RESOLVER), Some(ip::DEAD), None];
    if dead_first {
        both.swap(0, 1);
    }
    w.ip.inside.borrow_mut().worker.name_servers(both);
}

/// Somebody names the address of a name server on the link, which is silent.
/// The network server lets packets go there, and finds nobody. That is the
/// fault of whoever named it, and not the network's: the round goes on.
#[test]
fn a_silent_name_server_on_the_link() {
    let _turn = turn();
    type NamesIt = fn(&mut Plan);
    let ways: [(&str, NamesIt); 3] = [
        ("time", |p| p.elsewhere = Some((ip::DEAD, 123))),
        // Where names are asked for.
        ("names", |p| p.elsewhere = Some((ip::DEAD, 53))),
        ("keys", |_| ()),
    ];
    for (what, names_it) in ways {
        for dead_first in [false, true] {
            let mut w = World::new(1);
            one_is_dead(&w, dead_first);
            w.fates = vec![names_it; 2];
            if what == "keys" {
                // Whoever gives the names lies about two of them.
                w.names[..2].fill(vec![ip::DEAD]);
            }
            let mut p = w.program();
            let case = format!("{what}, {dead_first}");
            assert!(w.go_for_a_date(&mut p, ROUND), "{case}");
            w.is_right();
            // One round was enough, and the log has who was at fault.
            assert_eq!(w.said(), [N::NO_ADDRESS, N::TRYING], "{case}");
            let named = w.lines("there is no way to its address");
            let all = w.order.len();
            assert_eq!(named, all - 3, "{case}: {:?}", w.rig.lines());
            assert!(named >= 1, "{case}");
            w.end(p);
        }
    }
}

/// Three servers give no time, and one of those names the silent name server.
/// Nobody is asked more often for that.
#[test]
fn the_delays_grow_though_a_name_server_is_silent() {
    let _turn = turn();
    let mut asked = Vec::new();
    for names_it in [dead, |p: &mut Plan| p.elsewhere = Some((ip::DEAD, 123))] {
        let mut w = World::new(1);
        one_is_dead(&w, false);
        w.fates = vec![names_it, |p| p.stops = Stops::Time, |p| {
            p.stops = Stops::Time
        }];
        let mut p = w.program();
        assert!(!w.go_for_a_date(&mut p, 1_800_000));
        w.has_no_date();
        let told = w.said().iter().filter(|s| **s == N::NO_ADDRESS).count();
        assert_eq!(told, 1, "before it had an address");
        asked.push(
            w.order
                .iter()
                .map(|n| w.servers[*n].did)
                .collect::<Vec<_>>(),
        );
        w.end(p);
    }
    println!("{asked:?}");
    for did in asked.iter().flatten() {
        assert!(did.connections <= 16, "{asked:?}");
    }
}

/// Two servers break off, at each stage there is, or are wrong in some other
/// way. The other three do.
#[test]
fn servers_that_break_off() {
    let _turn = turn();
    let stops = STOPS.map(|s| (s, Trick::None));
    let tricks = TRICKS.map(|t| (Stops::Never, t));
    for (stops, trick) in stops.into_iter().chain(tricks) {
        let mut w = World::new(1);
        // The first two under one root, so that the others have two roots.
        for s in &mut w.servers[..2] {
            (s.plan.stops, s.plan.trick) = (stops, trick);
        }
        let mut p = w.program();
        let came = w.go_for_a_date(&mut p, 2 * ROUND);
        assert!(came, "{stops:?}, {trick:?}: {:?}", w.rig.lines());
        w.is_right();
        w.end(p);
    }
}

/// All five do. There is no date, and none is asked again and again.
#[test]
fn nobody_goes_to_the_end() {
    let _turn = turn();
    let stops = STOPS.map(|s| (s, Trick::None));
    let tricks = TRICKS.map(|t| (Stops::Never, t));
    for (stops, trick) in stops.into_iter().chain(tricks) {
        // One answer of each is enough.
        if stops == Stops::SecondTime {
            continue;
        }
        let mut w = World::new(1);
        for s in &mut w.servers {
            (s.plan.stops, s.plan.trick) = (stops, trick);
        }
        let mut p = w.program();
        assert!(!w.go_for_a_date(&mut p, 2 * ROUND), "{stops:?}, {trick:?}");
        w.has_no_date();
        for s in &w.servers {
            let connections = s.did.connections;
            assert!(connections <= 8, "{stops:?}, {trick:?}: {connections}");
        }
        assert!(w.said().contains(&N::NO_ANSWER), "{stops:?}, {trick:?}");
        w.end(p);
    }
}

/// The servers' TCP gives everything in small pieces, slowly. One of them
/// has the longer keys, and another its time at another address.
#[test]
fn small_pieces() {
    let _turn = turn();
    let octets = |p: &mut Plan| (p.piece, p.aead) = (3, Aead::Siv512);
    let elsewhere = |p: &mut Plan| {
        let mut there = p.address.segments();
        there[7] = 9;
        p.elsewhere = Some((there.into(), 4_123));
        (p.piece, p.pause) = (40, 100 * MS);
    };
    let slow = |p: &mut Plan| (p.piece, p.pause) = (200, 1_000 * MS);
    let mut w = World::new(1);
    w.fates = vec![octets, elsewhere, slow];
    let mut p = w.program();
    assert!(w.go_for_a_date(&mut p, ROUND), "{:?}", w.rig.lines());
    w.is_right();
    assert_eq!(w.order.len(), 3, "nobody took too long");
    w.end(p);
}

/// The network server ends the program's sessions in the middle of a round,
/// at several moments, one or both. A new round finds the date, and no
/// server is blamed.
#[test]
fn the_network_session_is_lost() {
    let _turn = turn();
    for (after, which) in [
        (1, &[0, 1][..]),
        (3, &[0]),
        (9, &[1]),
        (15, &[1]),
        (25, &[0, 1]),
        (40, &[0]),
    ] {
        let mut w = World::new(1);
        let mut p = w.program();
        assert!(w.go(&mut p, ROUND, |w| !w.order.is_empty()));
        let steps = w.steps + after;
        w.go(&mut p, ROUND, |w| w.steps >= steps);
        assert!(p.asks(), "after {after}");
        for n in which {
            let number = w.grants[*n];
            w.ip.end_sessions(number);
        }
        assert!(w.go_for_a_date(&mut p, ROUND));
        w.is_right();
        let lines = w.rig.lines();
        assert_eq!(w.lines("no session with the network's"), 1, "{lines:?}");
        assert_eq!(w.lines("no time from"), 0, "{lines:?}");
        w.end(p);
    }
}

/// Without the entropy service nobody is asked.
#[test]
fn no_entropy_service() {
    let _turn = turn();
    let mut w = World::new(1);
    w.rig.entropy.stops();
    let mut p = w.program();
    assert!(!w.go_for_a_date(&mut p, 60_000));
    w.has_no_date();
    assert_eq!((w.order.len(), w.connections()), (0, 0));
    w.rig.entropy.answers();
    assert!(w.go_for_a_date(&mut p, ROUND));
    w.is_right();
    w.end(p);
}

/// The machine is restored in the middle of a round. Nothing more goes to a
/// server with the old random numbers, and the next round begins anew.
#[test]
fn a_restore() {
    let _turn = turn();
    for after in [2, 8, 14, 20, 30] {
        let mut w = World::new(1);
        let mut p = w.program();
        assert!(w.go(&mut p, ROUND, |w| !w.order.is_empty()));
        let steps = w.steps + after;
        w.go(&mut p, ROUND, |w| w.steps >= steps);
        assert!(p.asks());
        w.rig.entropy.c.restore();
        let now = w.now();
        // What is on its way still arrives.
        w.go(&mut p, 100, |_| false);
        let did: Vec<_> = w.servers.iter().map(|s| s.did).collect();
        w.go(&mut p, 9_000, |_| false);
        let later: Vec<_> = w.servers.iter().map(|s| s.did).collect();
        assert_eq!(did, later);
        // The entropy service waits for its reseed.
        w.go(&mut p, 5_000, |_| false);
        w.rig.entropy.c.reseed();
        assert!(
            w.go_for_a_date(&mut p, ROUND),
            "{after}: {:?}",
            w.rig.lines()
        );
        assert!(w.now() - now >= 10_000);
        w.is_right();
        assert_eq!(w.lines("the machine was restored"), 1);
        w.end(p);
    }
}

/// A restore in the middle of a turn, just before the first packet to the
/// name server, or before the first segment to a time server. It doesn't go
/// out.
#[test]
fn a_restore_in_the_middle_of_a_turn() {
    let _turn = turn();
    // The flow for names is mapped twice, and then the one for segments.
    for (flow, asked) in [(2, 0), (3, 1)] {
        let mut w = World::new(1);
        let mut p = w.program();
        let c = w.rig.entropy.c.clone();
        *w.rig.did.at_map.borrow_mut() = Some((flow, Box::new(move || c.restore())));
        assert!(w.go(&mut p, ROUND, |w| w.rig.did.maps.get() == flow));
        // The entropy service notices at its next request.
        w.go(&mut p, 14_000, |_| false);
        assert!(!p.asks());
        assert_eq!((w.order.len(), w.connections()), (asked, 0));
        assert_eq!(w.lines("the machine was restored"), 1);
        w.rig.entropy.c.reseed();
        assert!(w.go_for_a_date(&mut p, ROUND));
        w.is_right();
        w.end(p);
    }
}

/// The time service is gone for a while. The servers aren't asked for
/// nothing: what they said is kept for it, or they are asked once it is
/// back.
#[test]
fn the_time_service_is_gone() {
    let _turn = turn();
    for from_the_start in [true, false] {
        let mut w = World::new(1);
        if from_the_start {
            w.rig.time.hangs();
        }
        let mut p = w.program();
        w.go(&mut p, ROUND, |w| w.connections() == 2);
        w.rig.time.hangs();
        w.go(&mut p, 120_000, |_| false);
        assert_eq!(w.rig.time.service.borrow().handed, []);
        let connections = w.connections();
        assert!(connections <= 5, "{connections}");
        w.rig.time.answers();
        keeper::restart(&w.rig.time, false);
        assert!(w.go_for_a_date(&mut p, ROUND));
        w.is_right();
        w.end(p);
    }
}

/// A person confirmed a date that is 12 hours too early. The time service answers
/// that the servers' time isn't that, and the node has none that counts.
#[test]
fn a_person_said_something_else() {
    let _turn = turn();
    let mut w = World::new(1);
    let mut keeper = w.rig.time.service.borrow_mut();
    keeper.confirm(-i128::from(DAY) / 2);
    drop(keeper);
    let mut p = w.program();
    let differs = |w: &World| {
        let keeper = w.rig.time.service.borrow();
        let last = keeper.handed.last();
        last.is_some_and(|h| h.1 == Err(NotAgreed::PersonDiffers))
    };
    assert!(w.go(&mut p, ROUND, differs), "{:?}", w.rig.lines());
    w.go(&mut p, 1_000, |_| false);
    w.has_no_date();
    assert_eq!(w.lines("a person confirmed another one"), 1);
    // The person says the right one after all.
    let mut keeper = w.rig.time.service.borrow_mut();
    keeper.confirm(-i128::from(S) / 2);
    drop(keeper);
    let taken = |w: &World| {
        let keeper = w.rig.time.service.borrow();
        keeper.handed.last().is_some_and(|h| h.1.is_ok())
    };
    assert!(w.go(&mut p, 2 * ROUND, taken), "{:?}", w.rig.lines());
    w.is_right();
    w.end(p);
}

/// The network server of the node talks to many peers all the while. Both
/// get on.
#[test]
fn the_other_flow_is_busy() {
    let _turn = turn();
    let mut w = World::new(1);
    let mut busy = w.ip.network_server();
    let mut p = w.program();
    assert!(w.go(&mut p, ROUND, |w| w.ip.is_usable()));
    let port = busy.open().unwrap();
    let own = w.ip.address();
    let (mut sent, mut came) = (0, 0);
    let mut heard = 0;
    while w.off().is_none() {
        assert!(w.now() < ROUND);
        for n in 0..4u16 {
            // Two behind the router, and two on the link.
            let mut peer = if n < 2 { ip::FAR } else { ip::NEAR }.segments();
            peer[7] ^= n << 8;
            busy.sent().unwrap();
            assert_eq!(busy.say(peer.into(), &[7; 900]), ip::ACCEPTED);
            sent += 1;
            w.ip.datagram(peer.into(), port, &[8; 900]);
            came += 1;
        }
        w.go(&mut p, 200, |_| false);
        heard += busy.take().len();
    }
    w.is_right();
    w.go(&mut p, 1_000, |_| false);
    heard += busy.take().len();
    assert!(sent >= 60, "{sent}");
    assert_eq!((w.got.len(), heard), (sent, came));
    assert!(w.got.iter().all(|d| d.source == own && d.data == [7; 900]));
    w.end(p);
}

/// Servers of all kinds, packets that get lost, and sessions that end. The
/// date is right or there is none. With three good servers under two roots
/// and a cable that loses little, there is one.
#[test]
fn seeded_runs() {
    let _turn = turn();
    let mut most = [0; 3];
    let mut dates = 0;
    for seed in 0..runs(60) {
        let mut w = World::new(seed);
        w.loses = w.rng.pick(&[0, 0, 2, 10]);
        w.late = w.rng.pick(&[2, 30, 150]);
        let mut bad = w.rng.pick(&[0, 1, 2, 2]);
        let mut good = [true; 5];
        while bad > 0 {
            let n = w.rng.below(5) as usize;
            bad -= u32::from(std::mem::replace(&mut good[n], false));
        }
        for (n, good) in good.into_iter().enumerate() {
            let (rng, plan) = (&mut w.rng, &mut w.servers[n].plan);
            plan.aead = rng.pick(&[Aead::Siv256, Aead::Siv512]);
            plan.piece = rng.pick(&[100, 500, usize::MAX]);
            plan.pause = rng.below(20) * MS;
            if !good {
                match rng.below(3) {
                    0 => plan.wrong = rng.pick(&[-HOUR, HOUR, 5 * i128::from(S)]),
                    1 => plan.stops = rng.pick(&STOPS),
                    _ => plan.trick = rng.pick(&TRICKS),
                }
                if plan.trick == Trick::Flood {
                    plan.piece = usize::MAX;
                }
            }
        }
        let mut p = w.program();
        if w.rng.one_in(4) {
            let steps = w.steps + w.rng.below(100) as u32;
            w.go(&mut p, ROUND, |w| w.steps >= steps);
            let number = w.grants[w.rng.below(2) as usize];
            w.ip.end_sessions(number);
        }
        // The kernel's bound is some 4,000 steps, for all servers together.
        w.go(&mut p, 3 * ROUND, |w| w.off().is_some() || w.steps >= 3_000);
        let mut roots: Vec<_> = (0..5).filter(|n| good[*n]).map(|n| ROOTS[n]).collect();
        roots.sort();
        roots.dedup();
        if w.off().is_some() {
            w.is_right();
            dates += 1;
        } else {
            w.has_no_date();
            let hard = w.loses > 2 || roots.len() < 2;
            assert!(hard, "seed {seed}: {:?}", w.rig.lines());
        }
        assert!(quiet::most() < HEAP);
        let now = [w.turns, w.steps, quiet::most() as u32];
        most = [0, 1, 2].map(|n| most[n].max(now[n]));
        w.end(p);
    }
    println!(
        "{dates} dates in {} runs. At most {} turns of the program, {} of the \
         world, and {} KiB of heap",
        runs(60),
        most[0],
        most[1],
        most[2] / 1_024
    );
    assert!(dates * 10 >= runs(60) * 9);
}
