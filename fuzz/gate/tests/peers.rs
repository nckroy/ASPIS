// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The network server's engine with as many peers as it takes, and more
//! (C29). It is here and not in `crates/rpc` because it needs certificates
//! that the tests make, with aspis-x509's `testing` feature. The model
//! network is `crates/rpc`'s own.

#[path = "../../../crates/x509/tests/common/mod.rs"]
mod common;
#[path = "../../../crates/rpc/tests/nodes/mod.rs"]
mod nodes;
#[path = "peers/realm.rs"]
mod realm;

use aspis_quic::config::transport;
use aspis_quic::quinn_proto::Dir;
use aspis_rpc::codes::Close;
use aspis_rpc::peers::limits::{CONNECTIONS, PEERS, SECOND};
use aspis_rpc::peers::{Event, Stage, Why};
use nodes::*;
use realm::node;

type Net = World<Real>;

/// The host that the tests look at.
const A: usize = 0;

fn confirmed(world: &Net) -> usize {
    let links = world.links(A).into_iter();
    links.filter(|l| l.stage.is_confirmed()).count()
}

/// Why `A` closed this connection.
fn code(world: &Net, raw: usize) -> Option<Close> {
    let lost = world.raws[raw].lost.as_ref()?;
    let has =
        |c: &Close| lost.starts_with("closed by peer") && lost.contains(&c.code().to_string());
    [Close::Busy, Close::Duplicate, Close::Protocol]
        .into_iter()
        .find(has)
}

/// Eight nodes have a connection that is held. The ninth is told that there
/// is no place, tries again and again, and gets in when one is free.
#[test]
fn a_ninth_peer_waits_for_a_place() {
    let _lock = lock();
    let mut world = Net::new(1);
    world.add(&NODE);
    for n in 0..PEERS {
        let host = world.add(node(n));
        world.introduce(host, A);
        world.hold(host, A);
        let joined = world.run_until(30 * SECOND, |w| w.is_one(A, host));
        assert!(joined, "{n}: {}", world.shown(A));
    }
    let late = world.add(node(PEERS));
    world.introduce(late, A);
    world.hold(late, A);
    world.run_for(60 * SECOND);
    assert_eq!(confirmed(&world), PEERS);
    let events = world.events(late);
    assert!((3..10).contains(&events.len()), "{events:?}");
    let busy = Why::Closed(Close::Busy.code());
    let turned_away = |e: &Event| matches!(e, Event::Unreachable { why, .. } if *why == busy);
    assert!(events.iter().all(turned_away), "{events:?}");
    // The places are kept by those who hold something.
    for host in 1..=PEERS {
        assert!(world.is_one(A, host));
    }
    let first = world.hosts[A].who.id;
    world.with(1, |peers, _| peers.hold(first, false).unwrap());
    assert!(world.run_until(120 * SECOND, |w| w.is_one(A, late)));
    assert_eq!(confirmed(&world), PEERS);
}

/// This node reaches eight of ten nodes, and dials the others when there is
/// a place, not before.
#[test]
fn a_node_dials_as_many_as_it_has_places_for() {
    let _lock = lock();
    let mut world = Net::new(2);
    world.add(&NODE);
    for n in 0..PEERS + 2 {
        let host = world.add(node(n));
        world.introduce(A, host);
        world.hold(A, host);
    }
    let all = |w: &mut Net| confirmed(w) == PEERS;
    assert!(world.run_until(60 * SECOND, all), "{}", world.shown(A));
    let sent = |w: &Net| -> Vec<usize> {
        let to = |h: &Host<Real>| w.hosts[A].sent.iter().filter(|s| s.1 == h.at).count();
        w.hosts[1..].iter().map(to).collect()
    };
    world.run_for(5 * SECOND);
    let before = sent(&world);
    world.run_for(60 * SECOND);
    let after = sent(&world);
    let quiet: Vec<_> = (1..=PEERS + 2)
        .filter(|h| world.standing(A, *h).is_none())
        .collect();
    assert_eq!(quiet.len(), 2);
    for host in &quiet {
        assert_eq!(before[host - 1], after[host - 1], "no place, no datagram");
    }
    assert!(
        world
            .events(A)
            .iter()
            .all(|e| matches!(e, Event::Standing { .. }))
    );
    let gone = world.hosts[(1..=PEERS).find(|h| !quiet.contains(h)).unwrap()]
        .who
        .id;
    world.with(A, |peers, _| peers.hold(gone, false).unwrap());
    let ninth = |w: &mut Net| quiet.iter().any(|h| w.standing(A, *h).is_some());
    assert!(world.run_until(60 * SECOND, ninth));
}

/// Two connections of one peer are for the time in which both dial. There
/// are two places for all of them together.
#[test]
fn there_are_ten_connections() {
    let _lock = lock();
    let mut world = Net::new(3);
    world.add(&NODE);
    let to = world.hosts[A].at;
    let dial = |world: &mut Net, n: usize| {
        let raw = world.add_raw(node(n), transport());
        let at = location(world.raws[raw].at);
        let locator = &mut world.hosts[A].locator;
        locator.configure(node(n).id.authority(), at).unwrap();
        world.raw(raw, |r, now| r.dial(now, to));
        // A node begins one in two seconds.
        assert!(world.run_until(4 * SECOND, |w| w.raws[raw].connected));
        world.run_for(SECOND / 10);
        raw
    };
    // Nobody says hello, so nothing is decided for 10 s.
    let raws: Vec<_> = (0..PEERS).map(|n| dial(&mut world, n)).collect();
    let second = [dial(&mut world, 0), dial(&mut world, 1)];
    assert_eq!(world.links(A).len(), CONNECTIONS);
    let more = [dial(&mut world, 2), dial(&mut world, PEERS)];
    for raw in more {
        assert_eq!(code(&world, raw), Some(Close::Busy));
    }
    for raw in raws.iter().chain(&second) {
        assert_eq!(world.raws[*raw].lost, None);
    }
    // One of them says something else, which costs it its place.
    world.raw(raws[7], |r, _| r.say(Dir::Uni, &[1; 40], true));
    world.run_for(SECOND / 10);
    assert_eq!(code(&world, raws[7]), Some(Close::Protocol));
    let again = dial(&mut world, 2);
    assert_eq!(world.raws[again].lost, None);
    let greeted = |l: &aspis_rpc::peers::View| l.stage == Stage::Greeted;
    assert!(world.links(A).iter().all(greeted));
    world.run_for(12 * SECOND);
    assert!(world.links(A).is_empty());
}
