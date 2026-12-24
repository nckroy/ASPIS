// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who may be a peer, and how a connection with it begins and ends, with
//! real TLS (C29). What needs more certificates than `crates/x509`'s golden
//! ones is in `fuzz/gate/tests/peers.rs`.

mod nodes;

use std::net::SocketAddr;

use aspis_quic::config::transport;
use aspis_quic::quinn_proto::{Dir, VarInt};
use aspis_rpc::codes::{Close, Reset};
use aspis_rpc::peers::limits::{
    AGAIN, FIRST_ANSWER, HANDSHAKE, HELLO, LONGEST_WAIT, PORT, SECOND, SILENCE, STATELESS, WANTED,
};
use aspis_rpc::peers::{
    Answer, Ask, BadCredentials, Event, Nobody, Peers, Quic, Stage, Turn, Unwanted, Why, ask,
};
use aspis_x509::{Certificate, PathError};
use nodes::*;

type Net = World<Real>;

/// The host that each test looks at, and its peer.
const A: usize = 0;
const B: usize = 1;

fn peer() -> aspis_object_id::ObjectId {
    PEER.id
}

/// Why the attempts of `host` failed.
fn failures(world: &Net, host: usize) -> Vec<Why> {
    let events = world.events(host).into_iter();
    let why = events.filter_map(|e| match e {
        Event::Unreachable { why, .. } => Some(why),
        _ => None,
    });
    why.collect()
}

/// Two nodes with a connection that `A` opened.
fn joined(seed: u64) -> Net {
    let mut world = Net::pair(seed);
    world.hold(A, B);
    assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
    world
}

// ---- A connection -------------------------------------------------------------

#[test]
fn two_nodes_have_one_connection() {
    let _lock = lock();
    let world = joined(1);
    for (host, other) in [(A, B), (B, A)] {
        let link = world.standing(host, other).unwrap();
        let node = world.hosts[other].who.id;
        assert_eq!(world.events(host), [Event::Standing { node, link }]);
        // Where the peer is proved to be is the first address to try.
        let locator = &world.hosts[host].locator;
        let found = locator.candidates(node.authority(), world.now).unwrap();
        assert_eq!(found.first(), location(world.hosts[other].at));
        // Until then, everything was a stranger's.
        let sent = &world.hosts[host].sent;
        assert!(sent.first().unwrap().3 && !sent.last().unwrap().3);
        let turn = sent.iter().position(|s| !s.3).unwrap();
        assert!(sent[turn..].iter().all(|s| !s.3), "never again unproved");
        // Two questions about the peer, and one signature.
        let asked = &world.hosts[host].questions;
        let kinds = |f: fn(&Ask) -> bool| asked.iter().filter(|(_, q)| f(&q.ask)).count();
        assert_eq!(kinds(|a| matches!(a, Ask::Signature(_))), 1);
        assert_eq!(kinds(|a| matches!(a, Ask::Date)), 1);
        assert_eq!(kinds(|a| matches!(a, Ask::Tree(_))), 1);
    }
}

/// B hears where A is from A alone, and dials it there later.
#[test]
fn a_proved_address_is_where_a_node_is_dialed() {
    let _lock = lock();
    let mut world = Net::new(2);
    world.add(&NODE);
    world.add(&PEER);
    world.introduce(A, B);
    let node = NODE.id;
    let nowhere = |w: &Net| w.hosts[B].locator.candidates(node.authority(), w.now);
    assert!(nowhere(&world).is_none());
    world.want(B, A, 0);
    world.want(A, B, SECOND);
    assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
    assert_eq!(
        nowhere(&world).unwrap().first(),
        location(world.hosts[A].at)
    );
    // Nobody holds anything, so it ends when nothing has come for 30 s.
    world.run_for(40 * SECOND);
    for (host, other) in [(A, &PEER), (B, &NODE)] {
        assert!(world.links(host).is_empty());
        let last = *world.events(host).last().unwrap();
        assert_eq!(last, Event::Ended { node: other.id });
    }
    world.hold(B, A);
    assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
    assert!(world.links(B)[0].dialed);
}

/// What is held keeps a connection alive, at either end.
#[test]
fn a_connection_lasts_while_something_is_held() {
    let _lock = lock();
    for holder in [A, B] {
        let mut world = Net::pair(3);
        world.want(A, B, 5 * SECOND);
        assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
        world.hold(holder, 1 - holder);
        world.run_for(300 * SECOND);
        assert!(world.is_one(A, B), "{holder}");
        assert_eq!(world.events(A).len() + world.events(B).len(), 2);
        let node = world.hosts[1 - holder].who.id;
        world.with(holder, |p, _| p.hold(node, false).unwrap());
        world.run_for(45 * SECOND);
        assert!(world.links(A).is_empty() && world.links(B).is_empty());
        let wake = world.with(A, |p, turn| p.wake(turn.now));
        assert_eq!(wake, None, "nothing is left to do");
    }
}

#[test]
fn a_node_that_moves_is_believed_when_it_has_answered_there() {
    let _lock = lock();
    // Only the end that opened a connection may move (RFC 9000, section 9).
    let mut world = Net::pair(4);
    world.hold(B, A);
    assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
    let old = world.hosts[B].at;
    let new = address(77);
    world.hosts[B].at = new;
    // Its next datagram is a PING, within 10 s.
    let moved = |w: &Net| w.links(A)[0].remote == new;
    assert!(world.run_until(12 * SECOND, |w| moved(w)));
    let first = |w: &Net| {
        let at = w.hosts[A].locator.candidates(peer().authority(), w.now);
        at.unwrap().first()
    };
    assert!(world.links(A)[0].unproved, "anybody can write an address");
    assert_eq!(first(&world), location(old));
    let sent = world.hosts[A].sent.last().unwrap();
    assert!(sent.1 == new && sent.3, "{sent:?}");
    assert!(world.run_until(5 * SECOND, |w| !w.links(A)[0].unproved));
    assert_eq!(first(&world), location(new));
    world.run_for(60 * SECOND);
    assert!(world.is_one(A, B));
}

// ---- Who the peer is -------------------------------------------------------------

/// Every certificate that isn't a node's, through a whole handshake, at
/// both ends. The bad one's own engine believes that it is `PEER`.
#[test]
fn a_certificate_for_anything_else_is_refused() {
    let _lock = lock();
    let ca = "rpc-ca.cer";
    // What it shows, whose key signs, and why this node doesn't want it.
    // None: TLS finds out, and not the engine.
    let cases: &[(&[&str], &str, Option<Why>)] = &[
        (&["workload.cer", ca], "workload", None),
        (&["server.cer", "https-ca.cer"], "server", None),
        (&["server.cer", ca], "server", None),
        (&["tree.cer"], "tree", None),
        (&["genesis.cer"], "genesis", None),
        (&["genesis.cer", ca], "genesis", None),
        (&["root.cer"], "root", None),
        (&["rpc-ca.cer"], "rpc-ca", None),
        (
            &["peer.cer"],
            "peer",
            Some(Why::Certificate(PathError::NoIssuer)),
        ),
        (&["peer.cer", "https-ca.cer"], "peer", None),
        (&["peer.cer", "partner-root.cer"], "peer", None),
        (&["peer.cer", "cross.cer"], "peer", None),
        // Good certificates, and another's key.
        (&["peer.cer", ca], "bad-node", Some(Why::Handshake)),
        // This node's own.
        (&["node.cer", ca], "node", Some(Why::AnotherNode)),
    ];
    for (shows, signs, expected) in cases {
        let who = Who::liar(&PEER, shows, signs);
        for dials in [A, B] {
            let mut world = Net::new(5);
            world.add(&NODE);
            world.add(who);
            world.introduce(dials, 1 - dials);
            world.want(dials, 1 - dials, SECOND / 2);
            world.run_for(5 * SECOND);
            let case = format!("{shows:?} by {signs}, dialed by {dials}");
            let why = failures(&world, dials);
            assert_eq!(why.len(), 1, "{case}: {why:?}");
            if dials == A {
                match expected {
                    Some(expected) => assert_eq!(why[0], *expected, "{case}"),
                    None => assert!(matches!(why[0], Why::Certificate(_)), "{case}: {why:?}"),
                }
            }
            assert!(world.links(A).is_empty(), "{case}");
            assert!(world.hosts[A].sent.iter().all(|s| s.3), "{case}");
            // The tree was asked about no certificate but good ones.
            let tls = *signs == "bad-node";
            assert_eq!(world.hosts[A].tree.asked.len(), usize::from(tls), "{case}");
            if dials == B {
                let at = *location(world.hosts[B].at).ip();
                assert!(!world.hosts[A].locator.knows(&at), "{case}");
            }
        }
    }
}

/// A node with good certificates answers where another was dialed.
#[test]
fn the_node_that_was_dialed_is_the_one_that_answers() {
    let _lock = lock();
    let mut world = Net::new(6);
    world.add(&NODE);
    world.add(&BAD);
    let at = location(world.hosts[B].at);
    let locator = &mut world.hosts[A].locator;
    locator.configure(PEER.id.authority(), at).unwrap();
    world.with(A, |p, turn| {
        p.want(peer(), turn.now + SECOND / 2).unwrap();
        p.run(turn);
    });
    world.run_for(5 * SECOND);
    assert_eq!(failures(&world, A), [Why::AnotherNode]);
    assert!(world.links(A).is_empty());
    assert!(
        world.hosts[A].tree.asked.is_empty(),
        "it is wrong whatever the tree says"
    );
    // The same certificates do for a node that nobody was looking for.
    world.introduce(B, A);
    world.want(B, A, SECOND);
    assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
}

/// Each word of the tree, about the CA, the certificate and the node, at
/// the end that dials and at the one that is dialed.
#[test]
fn the_tree_decides_on_both_certificates_and_the_node() {
    let _lock = lock();
    let hash = |file: &str| {
        Certificate::decode(golden(file))
            .unwrap()
            .tbs_hash()
            .to_vec()
    };
    let id = peer().as_octets().to_vec();
    let cases = [
        (hash("rpc-ca.cer"), true, PathError::CaRevoked),
        (hash("rpc-ca.cer"), false, PathError::CaNotListed),
        (hash("peer.cer"), true, PathError::Revoked),
        (hash("peer.cer"), false, PathError::NotListed),
        (id.clone(), true, PathError::Revoked),
        (id, false, PathError::NotListed),
    ];
    for (what, revoked, error) in cases {
        for dials in [A, B] {
            let mut world = Net::pair(7);
            let tree = &mut world.hosts[A].tree;
            let set = if revoked {
                &mut tree.revoked
            } else {
                &mut tree.unlisted
            };
            set.insert(what.clone());
            world.want(dials, 1 - dials, SECOND / 2);
            world.run_for(5 * SECOND);
            let why = failures(&world, dials);
            if dials == A {
                assert_eq!(why, [Why::Certificate(error)]);
            } else {
                assert_eq!(why, [Why::Refused], "it hears a TLS alert");
            }
            assert!(world.links(A).is_empty() && world.standing(B, A).is_none());
            // It was asked once, about all three.
            let asked = &world.hosts[A].tree.asked;
            let whole = |f: &str| <[u8; 32]>::try_from(hash(f)).unwrap();
            assert_eq!(
                *asked,
                [(whole("rpc-ca.cer"), whole("peer.cer"), Some(peer()))]
            );
        }
    }
}

/// The date of the time service decides, without leeway.
#[test]
fn certificates_are_in_force_in_their_dates_only() {
    let _lock = lock();
    let validity = |f: &str| *Certificate::decode(golden(f)).unwrap().validity();
    let node = validity("peer.cer");
    let (first, last) = (node.not_before().seconds(), node.not_after().seconds());
    // The verdict is asked for within the first second after the count's.
    for (date, good) in [
        (first - 3, false),
        (first, true),
        (last - 3, true),
        (last, false),
    ] {
        for dials in [A, B] {
            let mut world = Net::pair(8);
            world.hosts[A].date = Some(date);
            world.hosts[B].date = Some(first + 60);
            world.want(dials, 1 - dials, SECOND / 2);
            let connected = world.run_until(SECOND, |w| w.is_one(A, B));
            assert_eq!(connected, good, "{} s after the first second", date - first);
            if !good && dials == A {
                let why = failures(&world, A);
                assert!(matches!(why[..], [Why::Certificate(_)]), "{why:?}");
            }
        }
    }
}

#[test]
fn without_a_date_or_a_word_of_the_tree_there_is_no_connection() {
    let _lock = lock();
    for (no_date, dials) in [(true, A), (true, B), (false, A), (false, B)] {
        let mut world = Net::pair(9);
        let h = &mut world.hosts[A];
        if no_date {
            h.date = None;
        } else {
            h.tree.stands = None;
        }
        world.want(dials, 1 - dials, SECOND / 2);
        world.run_for(SILENCE - SECOND);
        assert_eq!(world.links(A).len(), 1);
        assert_ne!(world.links(A)[0].stage, Stage::Confirmed);
        // It is asked again every second, under another number.
        let asked = &world.hosts[A].questions;
        assert!((18..=22).contains(&asked.len()), "{}", asked.len());
        let numbers: std::collections::BTreeSet<_> = asked.iter().map(|(_, q)| q.number).collect();
        assert_eq!(numbers.len(), asked.len());
        world.run_for(2 * SECOND);
        assert!(world.links(A).is_empty(), "after 20 s it is given up");
        if dials == A {
            assert_eq!(failures(&world, A), [Why::Unanswered]);
        }
    }
    // It may come late, and then all is well.
    let mut world = Net::pair(10);
    world.hosts[A].date = None;
    world.hosts[A].tree.stands = None;
    world.want(A, B, SECOND);
    world.run_for(5 * SECOND);
    world.hosts[A].date = Some(DATE);
    world.run_for(5 * SECOND);
    assert!(!world.is_one(A, B));
    world.hosts[A].tree.stands = Some(STANDS);
    assert!(world.run_until(2 * AGAIN, |w| w.is_one(A, B)));
}

/// A statement that has already ended when it comes says nothing.
#[test]
fn an_answer_that_no_longer_stands_is_none() {
    let _lock = lock();
    let mut world = Net::pair(11);
    world.hosts[A].tree.stands = Some(3 * SECOND);
    world.hosts[A].replies = after(Some(0), Some(0), Some(4 * SECOND));
    world.want(A, B, SECOND);
    world.run_for(SILENCE + 2 * SECOND);
    assert_eq!(failures(&world, A), [Why::Unanswered]);
    assert!(world.links(B).is_empty());
}

// ---- And stays ------------------------------------------------------------------

#[test]
fn what_the_tree_revokes_is_closed() {
    let _lock = lock();
    let leaf = Certificate::decode(golden("peer.cer")).unwrap().tbs_hash();
    let ca = Certificate::decode(golden("rpc-ca.cer"))
        .unwrap()
        .tbs_hash();
    for what in [leaf.to_vec(), ca.to_vec(), peer().as_octets().to_vec()] {
        for (dials, revoked) in [(A, true), (B, true), (A, false)] {
            let mut world = Net::pair(12);
            world.want(dials, 1 - dials, SECOND);
            assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
            world.change_tree(A, |tree| {
                let set = if revoked {
                    &mut tree.revoked
                } else {
                    &mut tree.unlisted
                };
                set.insert(what.clone());
            });
            world.run_for(SECOND);
            for host in [A, B] {
                assert!(world.links(host).is_empty());
                let last = *world.events(host).last().unwrap();
                assert_eq!(
                    last,
                    Event::Ended {
                        node: world.hosts[1 - host].who.id
                    }
                );
            }
            // It comes in no more.
            world.want(B, A, SECOND);
            world.run_for(10 * SECOND);
            assert!(world.standing(A, B).is_none() && world.standing(B, A).is_none());
        }
    }
}

/// A change of the tree that is about others changes nothing. The tree is
/// asked once for each change, also if many come before it answers.
#[test]
fn a_change_of_the_tree_is_asked_about() {
    let _lock = lock();
    let mut world = joined(13);
    world.hosts[A].replies = after(Some(0), Some(0), Some(3 * SECOND));
    let asked = |w: &Net| w.hosts[A].tree.asked.len();
    assert_eq!(asked(&world), 1);
    world.change_tree(A, |_| {});
    assert_eq!(asked(&world), 2);
    // While the answer is on its way, there are two more. It was made before
    // them, so one more question is needed.
    world.run_for(SECOND);
    world.change_tree(A, |_| {});
    world.change_tree(A, |_| {});
    assert_eq!(asked(&world), 2);
    world.run_for(10 * SECOND);
    assert_eq!(asked(&world), 3);
    assert!(world.is_one(A, B));
}

/// The tree's service may say so without an end, as when it starts again and
/// again. Each peer's question is asked once a second at most, and the last
/// news is never left out.
#[test]
fn news_of_the_tree_is_asked_about_once_a_second() {
    let _lock = lock();
    let mut world = joined(43);
    let asked = |w: &Net| w.hosts[A].tree.asked.len();
    for _ in 0..1000 {
        world.change_tree(A, |_| {});
        world.run_for(10 * MS);
    }
    assert!((10..=13).contains(&asked(&world)), "{}", asked(&world));
    world.change_tree(A, |tree| {
        tree.revoked.insert(peer().as_octets().to_vec());
    });
    world.run_for(AGAIN + MS);
    assert!(world.standing(A, B).is_none());
}

#[test]
fn an_answer_is_renewed_in_half_of_its_time_and_ends_with_it() {
    let _lock = lock();
    let mut world = Net::pair(14);
    world.hosts[A].tree.stands = Some(120 * SECOND);
    world.hold(A, B);
    assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
    let start = world.now;
    world.run_for(60 * SECOND);
    assert_eq!(world.hosts[A].tree.asked.len(), 2);
    let again = world.hosts[A].questions.last().unwrap().0;
    assert!(
        again.abs_diff(start + 60 * SECOND) < SECOND,
        "{}",
        again - start
    );
    // From now on the tree can't say, and what it said stands for the rest.
    let end = again + 120 * SECOND;
    world.hosts[A].tree.stands = None;
    world.run_for(end - world.now - 1);
    assert!(world.is_one(A, B));
    assert!(
        world.hosts[A].tree.asked.len() > 40,
        "it is asked again and again"
    );
    world.run_for(1);
    assert!(world.standing(A, B).is_none());
    world.run_for(SECOND);
    assert!(world.standing(B, A).is_none());
}

/// An answer to the renewal that is lost, and one that comes too late.
#[test]
fn a_renewal_that_is_lost_is_asked_for_again() {
    let _lock = lock();
    let mut world = joined(15);
    world.hosts[A].replies = after(Some(0), Some(0), None);
    world.change_tree(A, |_| {});
    world.run_for(SILENCE - SECOND);
    assert_eq!(world.hosts[A].tree.asked.len(), 2);
    world.hosts[A].replies = at_once();
    world.run_for(2 * SECOND);
    assert_eq!(world.hosts[A].tree.asked.len(), 3);
    world.run_for(60 * SECOND);
    assert_eq!(world.hosts[A].tree.asked.len(), 3);
    assert!(world.is_one(A, B));
}

/// The first certificate that ends takes the connection with it, to the
/// second, and no traffic keeps it.
#[test]
fn a_connection_ends_with_the_certificate() {
    let _lock = lock();
    let last = |f: &str| {
        let certificate = Certificate::decode(golden(f)).unwrap();
        certificate.validity().not_after().seconds()
    };
    assert!(last("peer.cer") < last("rpc-ca.cer") && last("rpc-ca.cer") < last("root.cer"));
    let mut world = Net::pair(16);
    // The certificate is valid until the count is 100 s, that second included.
    world.hosts[A].date = Some(last("peer.cer") - 100);
    world.hold(A, B);
    assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
    world.run_for(101 * SECOND - world.now - 1);
    assert!(world.is_one(A, B));
    world.run_for(1);
    assert!(world.standing(A, B).is_none());
    world.run_for(SECOND);
    assert!(world.links(B).is_empty());
}

/// The date is corrected while a connection stands, as after a laptop's
/// sleep: the node's count stood still, and the certificates have ended. And
/// the other way: a date that was too late made the end too early.
#[test]
fn a_corrected_date_moves_the_end() {
    let _lock = lock();
    let certificate = Certificate::decode(golden("peer.cer")).unwrap();
    let last = certificate.validity().not_after().seconds();
    let dates = |w: &Net| {
        let asked = w.hosts[A].questions.iter();
        asked.filter(|(_, q)| matches!(q.ask, Ask::Date)).count()
    };
    for told in [true, false] {
        let mut world = joined(44);
        let by = last - DATE + 86_400;
        if told {
            world.change_date(A, Some(by));
            world.run_for(MS);
        } else {
            // Nobody says so. It is found when the tree is asked again.
            world.hosts[A].date = Some(DATE + by);
            world.run_for(STANDS / 2 - 2 * SECOND);
            assert!(world.is_one(A, B));
            world.run_for(4 * SECOND);
        }
        assert!(world.standing(A, B).is_none(), "{told}");
        world.run_for(SECOND);
        assert!(world.links(B).is_empty());
        // Once at the start and once again. Then A dials B once more, whose
        // certificate has ended.
        assert!((2..=3).contains(&dates(&world)), "{}", dates(&world));
        // It isn't that the node was refused, so it is still known.
        let at = *location(world.hosts[B].at).ip();
        assert!(world.hosts[A].locator.knows(&at));
    }
    // 100 s are left, and then the date goes back by 50.
    let mut world = Net::pair(45);
    world.hosts[A].date = Some(last - 100);
    world.hold(A, B);
    assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
    world.change_date(A, Some(-50));
    world.run_for(151 * SECOND - world.now - 1);
    assert!(world.is_one(A, B));
    world.run_for(1);
    assert!(world.standing(A, B).is_none());
    // Without a date, the last end holds, and nobody asks without end.
    let mut world = Net::pair(46);
    world.hosts[A].date = Some(last - 100);
    world.hold(A, B);
    assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
    world.change_date(A, None);
    world.run_for(101 * SECOND - world.now - 1);
    assert!(world.is_one(A, B));
    assert_eq!(dates(&world), 2);
    world.run_for(1);
    assert!(world.standing(A, B).is_none());
}

/// It is corrected between the answer about the date and the verdict.
#[test]
fn a_date_that_changes_during_a_handshake_is_asked_for_again() {
    let _lock = lock();
    let certificate = Certificate::decode(golden("peer.cer")).unwrap();
    let last = certificate.validity().not_after().seconds();
    let mut world = Net::pair(47);
    world.hosts[A].replies = after(Some(0), Some(0), Some(3 * SECOND));
    world.hold(A, B);
    world.run_for(SECOND);
    assert_eq!(world.hosts[A].tree.asked.len(), 1);
    world.change_date(A, Some(last - DATE + 60));
    world.run_for(3 * SECOND);
    let ended = Event::Ended { node: peer() };
    assert!(world.links(A).is_empty() && !world.events(A).contains(&ended));
    assert!(world.standing(B, A).is_none());
}

/// The date was good, and the tree took longer than the certificate had.
#[test]
fn a_certificate_that_ends_before_the_verdict_is_refused() {
    let _lock = lock();
    let certificate = Certificate::decode(golden("peer.cer")).unwrap();
    let last = certificate.validity().not_after().seconds();
    for (tree, good) in [(1, true), (5, false)] {
        for dials in [A, B] {
            let mut world = Net::pair(42);
            world.hosts[A].date = Some(last - 4);
            world.hosts[A].replies = after(Some(0), Some(0), Some(tree * SECOND));
            world.want(dials, 1 - dials, SECOND / 2);
            assert_eq!(world.run_until(6 * SECOND, |w| w.is_one(A, B)), good);
            if !good {
                let stood = |e: &Event| matches!(e, Event::Standing { .. });
                assert!(!world.events(A).iter().chain(&world.events(B)).any(stood));
                assert!(world.links(A).is_empty());
                if dials == A {
                    assert_eq!(failures(&world, A), [Why::NotInForce]);
                }
            }
        }
    }
}

#[test]
fn a_connection_that_is_not_in_force_says_so() {
    let _lock = lock();
    let mut world = Net::new(17);
    world.add(&NODE);
    let raw = world.add_raw(&PEER, transport());
    greet(&mut world, raw);
    world.change_tree(A, |tree| {
        tree.revoked.insert(peer().as_octets().to_vec());
    });
    world.run_for(SECOND);
    assert_code(&world, raw, Close::NotInForce);
}

// ---- Questions and answers --------------------------------------------------------

/// Answers that come twice, late, for questions that nobody asked, and of
/// the wrong kind.
#[test]
fn only_the_first_answer_to_an_open_question_counts() {
    let _lock = lock();
    let mut world = Net::pair(18);
    for host in &mut world.hosts {
        host.replies = Box::new(|_, _, answer| {
            let wrong = match answer {
                Answer::Date(_) => Answer::Signature(Some(vec![1; 9])),
                _ => Answer::Date(None),
            };
            let nothing = match answer {
                Answer::Tree(_) => Answer::Tree(None),
                Answer::Date(_) => Answer::Date(None),
                Answer::Signature(_) => Answer::Signature(None),
            };
            let late = 7 * SECOND;
            vec![
                (0, wrong),
                (MS, answer.clone()),
                (MS, answer.clone()),
                (2 * MS, nothing),
                (late, answer),
            ]
        });
    }
    world.hold(A, B);
    assert!(world.run_until(SECOND, |w| w.is_one(A, B)));
    world.run_for(20 * SECOND);
    assert!(world.is_one(A, B));
    let taken = world.with(A, |p, turn| {
        p.answer(turn, u64::MAX, Answer::Tree(None)) || p.answer(turn, 0, Answer::Date(None))
    });
    assert!(!taken);
}

/// A wrong signature ends the handshake, and no answer of one ends it in
/// 20 s.
#[test]
fn a_signature_that_is_wrong_or_missing_ends_the_handshake() {
    let _lock = lock();
    for wrong in [true, false] {
        for bad in [A, B] {
            let mut world = Net::pair(19);
            world.hosts[bad].replies = Box::new(move |_, _, answer| match answer {
                Answer::Signature(Some(mut s)) if wrong => {
                    s[40] ^= 1;
                    vec![(0, Answer::Signature(Some(s)))]
                }
                Answer::Signature(_) => vec![],
                other => vec![(0, other)],
            });
            world.want(A, B, SECOND / 2);
            world.run_for(2 * SECOND);
            let over = world.links(A).is_empty() && world.links(B).is_empty();
            assert_eq!(over, wrong, "{bad}");
            world.run_for(SILENCE);
            assert!(world.links(bad).is_empty());
            assert!(world.standing(A, B).is_none() && world.standing(B, A).is_none());
            let why = failures(&world, A);
            match (wrong, bad) {
                (false, A) => assert_eq!(why, [Why::Unanswered]),
                // The other end hears of it, but not why: the code of an
                // application isn't sent before the handshake is over.
                _ => assert_eq!(why, [Why::Handshake]),
            }
        }
    }
}

/// A client is connected as soon as it has said its last word, and the
/// server may still wait for its verdict on it for 19 s.
#[test]
fn a_verdict_may_take_19_seconds() {
    let _lock = lock();
    for slow in [A, B] {
        let mut world = Net::pair(20);
        world.hosts[slow].replies = after(Some(0), Some(0), Some(19 * SECOND));
        world.hold(A, B);
        world.run_for(19 * SECOND);
        assert_eq!(world.links(A).len(), 1);
        assert_eq!(world.links(A)[0].stage, Stage::Handshake);
        assert!(world.run_until(SECOND, |w| w.is_one(A, B)), "{slow}");
        assert!(failures(&world, A).is_empty());
    }
}

/// Two questions one after the other share the 20 s, since nothing comes
/// from the peer in between.
#[test]
fn the_questions_of_one_silence_share_their_time() {
    let _lock = lock();
    for (each, good) in [(9, true), (12, false)] {
        let mut world = Net::pair(21);
        // The client asks for its verdict, and then for its signature.
        world.hosts[A].replies = after(Some(each * SECOND), Some(0), Some(each * SECOND));
        world.want(A, B, SECOND);
        assert!(world.run_until(SECOND, |w| !w.hosts[A].tree.asked.is_empty()));
        let start = world.now;
        world.cut.insert((A, B));
        world.run_for(SILENCE - SECOND);
        world.cut.clear();
        let connected = world.run_until(8 * SECOND, |w| w.is_one(A, B));
        assert_eq!(connected, good, "{each} s");
        if !good {
            assert_eq!(failures(&world, A), [Why::Unanswered]);
            let given_up = world.hosts[A].events[0].0 - start;
            assert!(given_up.abs_diff(SILENCE) < 100 * MS, "{given_up}");
        }
    }
    // The server's two are apart: the client's certificates are in between.
    let mut world = Net::pair(22);
    world.hosts[B].replies = after(Some(12 * SECOND), Some(0), Some(12 * SECOND));
    world.want(A, B, SECOND);
    world.run_for(26 * SECOND);
    assert!(world.is_one(A, B));
}

/// A handshake that goes on and on is over after 60 s.
#[test]
fn a_handshake_has_60_seconds() {
    let _lock = lock();
    let mut world = Net::new(23);
    world.add(&NODE);
    let raw = world.add_raw(&PEER, transport());
    // This peer never gives itself a signature, and keeps the line busy.
    world.raws[raw].answers = false;
    let to = world.hosts[A].at;
    world.raw(raw, |r, now| r.dial(now, to));
    for second in 1..=59 {
        world.run_for(SECOND);
        world.raw(raw, |r, _| r.quic().ping());
        assert_eq!(world.links(A).len(), 1, "after {second} s");
    }
    world.run_for(2 * SECOND);
    assert!(world.links(A).is_empty());
    assert!(world.now < SECOND + HANDSHAKE + 3 * SECOND);
}

// ---- Dialing ----------------------------------------------------------------------

#[test]
fn a_node_that_does_not_answer_is_dialed_less_and_less() {
    let _lock = lock();
    let mut world = Net::new(24);
    world.add(&NODE);
    let at = location(address(500));
    let locator = &mut world.hosts[A].locator;
    locator.configure(PEER.id.authority(), at).unwrap();
    world.with(A, |p, turn| {
        p.hold(peer(), true).unwrap();
        p.run(turn);
    });
    world.run_for(600 * SECOND);
    let events = &world.hosts[A].events;
    assert!(failures(&world, A).iter().all(|w| *w == Why::NoAnswer));
    let gaps: Vec<u64> = events.windows(2).map(|e| e[1].0 - e[0].0).collect();
    // The wait, and the time that the attempt itself gets.
    let expected = [1, 2, 4, 8, 16, 32, 60, 60, 60].map(|s| s * SECOND + FIRST_ANSWER);
    assert_eq!(gaps[..expected.len()], expected);
    assert_eq!(LONGEST_WAIT, 60 * SECOND);
    // Who isn't wanted any more isn't dialed.
    world.with(A, |p, _| p.hold(peer(), false).unwrap());
    let before = world.hosts[A].sent.len();
    world.run_for(200 * SECOND);
    assert!(world.hosts[A].sent.len() <= before + 8);
    assert_eq!(world.with(A, |p, turn| p.wake(turn.now)), None);
}

/// The next address is tried when one doesn't answer, or another node does.
#[test]
fn another_address_is_tried() {
    let _lock = lock();
    let mut world = Net::new(25);
    world.add(&NODE);
    world.add(&PEER);
    world.add(&BAD);
    let places = [address(500), world.hosts[2].at, world.hosts[B].at];
    for at in places {
        let locator = &mut world.hosts[A].locator;
        locator
            .configure(PEER.id.authority(), location(at))
            .unwrap();
    }
    world.want(A, B, 60 * SECOND);
    assert!(world.run_until(30 * SECOND, |w| w.is_one(A, B)));
    assert_eq!(failures(&world, A), [Why::NoAnswer, Why::AnotherNode]);
}

#[test]
fn who_can_be_wanted() {
    let mut world = World::<stand_in::StandIn>::new(26);
    world.add(&NODE);
    world.with(A, |p, turn| {
        assert_eq!(p.want(NODE.id, u64::MAX), Err(Unwanted::Own));
        let not_a_node = aspis_object_id::well_known::root_directory(peer().authority());
        assert_eq!(
            p.want(not_a_node.unwrap(), u64::MAX),
            Err(Unwanted::NotANode)
        );
        let node = |n: usize| {
            let authority = aspis_object_id::Uuid::v8_from_hash(&[n as u8; 16]);
            aspis_object_id::well_known::node_object(authority).unwrap()
        };
        for n in 0..WANTED {
            p.want(node(n), turn.now + SECOND).unwrap();
        }
        assert_eq!(p.want(peer(), u64::MAX), Err(Unwanted::Full));
        assert_eq!(p.hold(peer(), true), Err(Unwanted::Full));
        // What isn't held needs no place.
        p.hold(peer(), false).unwrap();
        p.want(node(3), turn.now + 5 * SECOND).unwrap();
        p.run(turn);
    });
    // Nobody knows where they are. All are given up when their time is over.
    let events = world.events(A);
    assert_eq!(events.len(), WANTED);
    let nowhere = |e: &Event| {
        matches!(
            e,
            Event::Unreachable {
                why: Why::NoAddress,
                ..
            }
        )
    };
    assert!(events.iter().all(nowhere));
    world.run_for(10 * SECOND);
    world.with(A, |p, turn| p.want(peer(), turn.now + 1).unwrap());
}

// ---- One connection for each pair ----------------------------------------------------

/// The review's case: A has dialed, B takes 5 s for its verdict on A, and
/// meanwhile dials A itself.
#[test]
fn a_node_that_dials_while_its_verdict_is_awaited() {
    let _lock = lock();
    // B's own dialing may be over before its verdict on A, or after it.
    for (own, name) in [(0, "before"), (4, "at the same time"), (9, "after")] {
        let mut world = Net::pair(27);
        let mut number = 0;
        world.hosts[B].replies = Box::new(move |_, _, answer| {
            let delay = match answer {
                Answer::Tree(_) => {
                    number += 1;
                    if number == 1 { 5 } else { own }
                }
                _ => 0,
            };
            vec![(delay * SECOND, answer)]
        });
        world.hold(A, B);
        assert!(world.run_until(3 * SECOND, |w| w.hosts[B].tree.asked.len() == 1));
        world.hold(B, A);
        assert!(world.run_until(20 * SECOND, |w| {
            w.links(A).iter().filter(|l| l.stage.is_confirmed()).count() == 2
                && w.links(B).iter().filter(|l| l.stage.is_confirmed()).count() == 2
        }));
        // What stays is the one that the node with the lower ID opened.
        let numbers = world.hosts[A].peers.numbers(&peer()).unwrap();
        assert!(NODE.id > PEER.id, "so B's stays");
        for (host, dialed) in [(A, false), (B, true)] {
            let link = world.standing(host, 1 - host).unwrap();
            let stands = world
                .links(host)
                .into_iter()
                .find(|l| l.link == link)
                .unwrap();
            assert_eq!(
                (stands.dialed, stands.stage),
                (dialed, Stage::Confirmed),
                "{name}"
            );
        }
        // The other one ends by itself, and nothing is lost.
        assert!(world.run_until(45 * SECOND, |w| w.is_one(A, B)), "{name}");
        assert_eq!(world.hosts[A].peers.numbers(&peer()), Some(numbers));
        let ended = |e: &Event| matches!(e, Event::Ended { .. });
        assert!(!world.events(A).iter().chain(&world.events(B)).any(ended));
    }
}

/// A peer that starts again has another number, so its new connection
/// stays, whoever opened it.
#[test]
fn a_peer_that_starts_again_takes_the_place_of_what_it_was() {
    let _lock = lock();
    for starts in [A, B] {
        let mut world = joined(28);
        world.hold(B, A);
        let other = 1 - starts;
        let (id, lost) = (world.hosts[starts].who.id, world.hosts[other].who.id);
        let before = world.hosts[other].peers.numbers(&id).unwrap();
        world.restart(starts);
        world.hold(starts, other);
        assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
        let now = world.hosts[other].peers.numbers(&id).unwrap();
        assert_ne!(before.1, now.1);
        assert_eq!(before.0, now.0, "the other still holds what it held");
        let link = world.standing(other, starts).unwrap();
        let events = world.events(other);
        let [.., ended, stands] = events[..] else {
            panic!("{events:?}")
        };
        assert_eq!(ended, Event::Ended { node: id });
        assert_eq!(stands, Event::Standing { node: id, link });
        let ended = |e: &Event| *e == Event::Ended { node: lost };
        assert!(!world.events(starts).iter().any(ended));
    }
}

/// A node loses its certificates at any moment while two connections begin,
/// and has them again a second later. Both ends still choose the same
/// connection, whatever they could have asked meanwhile. The world checks
/// that a confirmed connection stands or is leaving.
#[test]
fn certificates_that_go_and_come_back_change_no_choice() {
    let _lock = lock();
    let mut refused = 0;
    for host in [A, B] {
        // Two connections begin 40 ms apart, and each message takes 5.
        for at in (0..200).step_by(9) {
            let mut world = Net::pair(48);
            world.latency = (5 * MS, 5 * MS);
            for h in &mut world.hosts {
                h.replies = after(Some(7 * MS), Some(3 * MS), Some(11 * MS));
            }
            world.hold(A, B);
            let end = world.now + at * MS;
            world.run_for(40 * MS.min(at * MS));
            world.hold(B, A);
            world.run_for(end.saturating_sub(world.now));
            world.credentials(host, false);
            world.run_for(SECOND);
            refused += usize::from(world.standing(A, B).is_none());
            world.credentials(host, true);
            let name = format!("{host} at {at} ms");
            assert!(world.run_until(100 * SECOND, |w| w.is_one(A, B)), "{name}");
            world.run_for(100 * SECOND);
            assert!(world.is_one(A, B), "{name}");
            for host in [A, B] {
                let ended = |e: &Event| matches!(e, Event::Ended { .. });
                assert!(!world.events(host).iter().any(ended), "{name}");
            }
        }
    }
    println!("{refused} times there was no connection without them");
    assert!((5..40).contains(&refused), "{refused}");
}

// ---- A new certificate ------------------------------------------------------------

/// A node with a new certificate dials its peer anew, and calls go on there:
/// neither end has lost what it held. The old connection isn't used again.
#[test]
fn a_new_certificate_takes_a_new_connection() {
    let _lock = lock();
    for renews in [A, B] {
        let mut world = joined(60);
        world.hold(B, A);
        let old = [(A, B), (B, A)].map(|(h, o)| world.standing(h, o).unwrap());
        let numbers = world.hosts[A].peers.numbers(&peer()).unwrap();
        let who = renewed(world.hosts[renews].who, 1, 0);
        world.renew(renews, who);
        assert!(!world.is_new(A, B));
        // An address may begin another handshake after two seconds.
        assert!(world.run_until(5 * SECOND, |w| {
            let new = |h: usize, o| w.standing(h, o).is_some_and(|l| l != old[h]);
            new(A, B) && new(B, A)
        }));
        let link = world.standing(renews, 1 - renews).unwrap();
        let mine = world.links(renews).into_iter().find(|l| l.link == link);
        assert!(mine.is_some_and(|l| l.dialed && !l.older));
        assert!(world.run_until(95 * SECOND, |w| w.is_new(A, B)));
        assert_eq!(world.hosts[A].peers.numbers(&peer()), Some(numbers));
        // It stays so, with one handshake for one certificate.
        world.run_for(200 * SECOND);
        assert_eq!(world.standing(renews, 1 - renews), Some(link));
        for host in [A, B] {
            let events = world.events(host);
            assert_eq!(events.len(), 2, "{events:?}");
            let stands = |e: &Event| matches!(e, Event::Standing { .. });
            assert!(events.iter().all(stands), "{events:?}");
        }
        // The same certificate once more is no news.
        world.credentials(renews, true);
        world.run_for(20 * SECOND);
        assert!(world.is_new(A, B) && world.links(renews).len() == 1);
    }
}

/// Both at once: both dial, and one connection is left. Nothing is lost.
#[test]
fn two_new_certificates_leave_one_connection() {
    let _lock = lock();
    let mut world = joined(61);
    world.hold(B, A);
    for host in [A, B] {
        world.renew(host, renewed(world.hosts[host].who, 1, 0));
    }
    assert!(world.run_until(100 * SECOND, |w| w.is_new(A, B)));
    let ended = |e: &Event| matches!(e, Event::Ended { .. });
    for host in [A, B] {
        assert!(!world.events(host).iter().any(ended));
    }
}

/// Both renew, one some time after the other, so a third connection can come
/// while one end doesn't know yet which of the first two is left: what tells
/// it was lost. The third one waits, and **at every moment both ends have a
/// connection that stands.** And if both turn away what they dialed
/// themselves, they don't do so for ever.
#[test]
fn a_third_connection_ends_none_that_the_peer_still_uses() {
    let _lock = lock();
    let (mut busy, mut longest) = (0, 0);
    let apart = || (0..200).step_by(20).map(|apart| (apart, None));
    // The first hello is among these.
    let losses = (60..76).flat_map(|n| [20, 40, 100].map(|apart| (apart, Some(n))));
    let cases: Vec<(u64, Option<u32>)> = apart().chain(losses).collect();
    for (first, second) in [(A, B), (B, A)] {
        for (apart, lost) in &cases {
            let name = format!("{second} renews {apart} ms after {first}, lost: {lost:?}");
            let world = both_renew(first, second, *apart, *lost, &name);
            longest = longest.max(world.now);
            for host in [A, B] {
                let away = |why: &Why| *why == Why::Busy || *why == Why::Closed(Close::Busy.code());
                busy += usize::from(failures(&world, host).iter().any(away));
                let ended = |e: &Event| matches!(e, Event::Ended { .. });
                assert!(!world.events(host).iter().any(ended), "{name}");
            }
        }
    }
    println!("{busy} times one had to wait, {} ms at most", longest / MS);
    // The one that is left goes after 30 s.
    assert!(busy > 20 && longest < 60 * SECOND);
}

/// `second` renews `apart` milliseconds after `first`. Each datagram takes
/// about 50, and of those that `first` sends then, the one with the number
/// `lost` is lost.
fn both_renew(first: usize, second: usize, apart: u64, lost: Option<u32>, name: &str) -> Net {
    let mut world = joined(61);
    world.hold(B, A);
    // By then an address may begin another handshake.
    world.run_for(10 * SECOND);
    world.latency = (47 * MS, 53 * MS);
    let who = |h: usize| renewed([&NODE, &PEER][h], 1, 0);
    let (sender, mut sent) = (world.hosts[first].at, 0);
    world.tap = Some(Box::new(move |_, of| {
        sent += u32::from(of == sender);
        of != sender || Some(sent - 1) != lost
    }));
    world.renew(first, who(first));
    let from = world.now;
    let (mut waits, mut steps) = (true, 0);
    let done = world.run_until(100 * SECOND, |w| {
        steps += 1;
        assert!(steps < 200_000, "{name}");
        for (host, other) in [(A, B), (B, A)] {
            let stands = w.standing(host, other).is_some();
            assert!(stands, "{name}: nothing stands at {host}");
        }
        let since = (w.now - from) / MS;
        if waits && since >= apart {
            waits = false;
            w.renew(second, who(second));
        }
        !waits && w.is_new(A, B)
    });
    assert!(done, "{name}: {} {}", world.shown(A), world.shown(B));
    world
}

/// Two certificates with the same dates: the serial number decides, as it
/// does at the other end. An older certificate is no reason to dial.
#[test]
fn of_two_certificates_with_the_same_dates_one_is_the_later() {
    let _lock = lock();
    let mut world = joined(62);
    world.hold(B, A);
    let who = |serial| renewed(&NODE, 2, serial);
    world.renew(A, who(5));
    assert!(world.run_until(100 * SECOND, |w| w.is_new(A, B)));
    let link = world.standing(A, B);
    world.renew(A, who(4));
    world.run_for(60 * SECOND);
    assert!(world.is_one(A, B) && world.standing(A, B) == link);
    world.renew(A, who(6));
    assert!(world.run_until(100 * SECOND, |w| w.is_new(A, B)));
    assert_ne!(world.standing(A, B), link);
}

/// A node comes back from a backup: with an older certificate, and holding
/// nothing. The other end still has the connection to what it was, which
/// shows a later one. The new one stays at both ends.
#[test]
fn a_node_that_comes_back_with_an_older_certificate_is_heard() {
    let _lock = lock();
    for host in [A, B] {
        let mut world = joined(63);
        world.hold(B, A);
        let old = world.hosts[host].who;
        world.renew(host, renewed(old, 1, 0));
        assert!(world.run_until(100 * SECOND, |w| w.is_new(A, B)));
        world.hosts[host].who = old;
        world.restart(host);
        world.hold(host, 1 - host);
        // Well before the idle timeout ends the dead connection.
        assert!(world.run_until(5 * SECOND, |w| w.is_one(A, B)));
        assert!(world.links(host)[0].dialed);
        world.run_for(100 * SECOND);
        assert!(world.is_one(A, B));
    }
}

/// What a node learns when the other end refuses its certificate: that it
/// was refused, and not only that there was no handshake.
#[test]
fn a_refusal_over_a_certificate_says_so() {
    let _lock = lock();
    let mut world = Net::pair(64);
    let revoked = NODE.id.as_octets().to_vec();
    world.hosts[B].tree.revoked.insert(revoked);
    world.hold(A, B);
    world.run_for(500 * MS);
    let why = failures(&world, A);
    assert_eq!(why, [Why::Refused]);
    // This end refuses the other's, which counts too.
    let mut world = Net::pair(65);
    let revoked = PEER.id.as_octets().to_vec();
    world.hosts[A].tree.revoked.insert(revoked);
    world.hold(A, B);
    world.run_for(500 * MS);
    let [why] = failures(&world, A)[..] else {
        panic!("one attempt")
    };
    assert!(matches!(why, Why::Certificate(_)));
    assert!(why.is_over_a_certificate() && Why::Refused.is_over_a_certificate());
    assert!(Why::NotInForce.is_over_a_certificate());
    assert!(Why::Closed(Close::NotInForce.code()).is_over_a_certificate());
    for other in [
        Why::NoAnswer,
        Why::TimedOut,
        Why::Unanswered,
        Why::Handshake,
        Why::AnotherNode,
        Why::Busy,
        Why::Closed(Close::Busy.code()),
    ] {
        assert!(!other.is_over_a_certificate(), "{other:?}");
    }
}

// ---- The hello ----------------------------------------------------------------------

/// The octets of a hello with this number.
fn hello(number: u8) -> Vec<u8> {
    use aspis_call::extension::Extensions;
    use aspis_call::header::{Info, RequestId};
    use aspis_rpc::cap::Caps;
    use aspis_rpc::frame::Frame;
    use aspis_rpc::message::{Head, Message, RequestHead};
    let frame = Frame {
        caps: Caps::NONE,
        message: Message {
            head: Head::Request(RequestHead {
                info: Info::default(),
                method: 0xff0a,
                remaining: std::num::NonZeroU64::new(SECOND).unwrap(),
                id: RequestId([1; 16]),
                session: 0,
                extensions: Extensions::default(),
            }),
            body: &[number; 16],
        },
    };
    let mut octets = [0; 200];
    let mut w = idl_rt::wire::Writer::new(&mut octets);
    frame.encode(&mut w).unwrap();
    w.written().to_vec()
}

/// A peer without an engine dials `A` and says a good hello.
fn greet(world: &mut Net, raw: usize) {
    let to = world.hosts[A].at;
    world.raw(raw, |r, now| r.dial(now, to));
    assert!(world.run_until(SECOND, |w| w.raws[raw].connected));
    world.raw(raw, |r, _| r.say(Dir::Uni, &hello(1), true));
    let confirmed = |w: &Net| w.links(A).iter().any(|l| l.stage == Stage::Confirmed);
    assert!(world.run_until(SECOND, |w| confirmed(w)));
}

fn assert_code(world: &Net, raw: usize, code: Close) {
    let lost = world.raws[raw].lost.as_ref().expect("it is over");
    let number = code.code().to_string();
    assert!(
        lost.starts_with("closed by peer") && lost.contains(&number),
        "{lost}"
    );
}

#[test]
fn a_connection_without_a_good_hello_is_closed() {
    let _lock = lock();
    let long = [hello(1), vec![0; 4]].concat();
    let mut other = hello(1);
    // Another method of the protocol's.
    let at = other.windows(2).position(|w| w == [0xff, 0x0a]).unwrap();
    other[at + 1] = 0x01;
    let cases: [(&str, Vec<u8>, bool); 6] = [
        ("cut short", hello(1)[..40].to_vec(), true),
        ("with more behind it", long, true),
        ("another method", other, true),
        ("nothing", vec![], true),
        ("noise", vec![0xff; 64], true),
        ("without an end", vec![0; 4096], false),
    ];
    for (name, octets, ends) in cases {
        let mut world = Net::new(29);
        world.add(&NODE);
        let raw = world.add_raw(&PEER, transport());
        let to = world.hosts[A].at;
        world.raw(raw, |r, now| r.dial(now, to));
        assert!(world.run_until(SECOND, |w| w.raws[raw].connected));
        world.raw(raw, |r, _| r.say(Dir::Uni, &octets, ends));
        world.run_for(SECOND);
        assert!(world.links(A).is_empty(), "{name}");
        assert_code(&world, raw, Close::Protocol);
    }
}

#[test]
fn a_hello_has_10_seconds_and_nothing_goes_before_it() {
    let _lock = lock();
    let mut world = Net::new(30);
    world.add(&NODE);
    let raw = world.add_raw(&PEER, transport());
    let to = world.hosts[A].at;
    world.raw(raw, |r, now| r.dial(now, to));
    assert!(world.run_until(SECOND, |w| w.raws[raw].connected));
    // A call before the hello is neither read nor answered.
    let call = world.raw(raw, |r, _| r.say(Dir::Bi, &[0; 64], true));
    world.run_for(HELLO - SECOND);
    assert_eq!(world.links(A)[0].stage, Stage::Greeted);
    let quic = world.raws[raw].quic();
    let mut reply = quic.recv_stream(call);
    let mut chunks = reply.read(true).unwrap();
    assert!(
        chunks
            .next(100)
            .is_err_and(|e| e.to_string().contains("blocked"))
    );
    let _ = chunks.finalize();
    world.run_for(2 * SECOND);
    assert!(world.links(A).is_empty());
    assert_code(&world, raw, Close::Protocol);
}

/// There are no calls yet, so each stream after the hello is reset with the
/// code for "nobody has seen it". A second hello closes the connection.
#[test]
fn streams_after_the_hello_are_turned_away_and_a_second_hello_is_wrong() {
    let _lock = lock();
    let mut world = Net::new(31);
    world.add(&NODE);
    let raw = world.add_raw(&PEER, transport());
    greet(&mut world, raw);
    let mut other = hello(2);
    let at = other.windows(2).position(|w| w == [0xff, 0x0a]).unwrap();
    other[at + 1] = 0x09;
    // More than a peer may have open at once, so places come back.
    for round in 0..20 {
        let calls: Vec<_> = (0..5)
            .map(|_| world.raw(raw, |r, _| r.say(Dir::Bi, &[0; 64], round % 2 == 0)))
            .collect();
        world.raw(raw, |r, _| r.say(Dir::Uni, &other, true));
        world.raw(raw, |r, _| r.say(Dir::Uni, &[0; 9], true));
        world.run_for(SECOND);
        for id in calls {
            let mut stream = world.raws[raw].quic().recv_stream(id);
            let mut chunks = stream.read(true).unwrap();
            let rejected = VarInt::try_from(Reset::Rejected.code()).unwrap();
            let expected = aspis_quic::quinn_proto::ReadError::Reset(rejected);
            assert_eq!(chunks.next(9).unwrap_err(), expected);
            let _ = chunks.finalize();
        }
        assert_eq!(world.links(A)[0].stage, Stage::Confirmed, "{round}");
    }
    world.raw(raw, |r, _| r.say(Dir::Uni, &hello(2), true));
    world.run_for(SECOND);
    assert!(world.links(A).is_empty());
    assert_code(&world, raw, Close::Protocol);
}

/// A third connection of one peer has no place, unless one of the two is
/// only left over.
#[test]
fn a_peer_has_two_connections_at_most() {
    let _lock = lock();
    let mut world = Net::new(32);
    world.add(&NODE);
    let raws: Vec<_> = (0..4).map(|_| world.add_raw(&PEER, transport())).collect();
    let to = world.hosts[A].at;
    // Two that never say hello.
    for raw in &raws[..3] {
        world.raw(*raw, |r, now| r.dial(now, to));
        world.run_for(2 * SECOND);
    }
    assert_code(&world, raws[2], Close::Busy);
    assert_eq!(world.links(A).len(), 2);
    world.run_for(15 * SECOND);
    assert!(world.links(A).is_empty());
    // One that stands and one that is left, and then a third.
    let mut world = Net::new(33);
    world.add(&NODE);
    let raws: Vec<_> = (0..3).map(|_| world.add_raw(&PEER, transport())).collect();
    for raw in &raws {
        greet(&mut world, *raw);
        world.run_for(2 * SECOND);
    }
    let stages: Vec<_> = world.links(A).iter().map(|l| l.stage).collect();
    assert_eq!(
        stages,
        [Stage::Confirmed, Stage::Leaving],
        "the first stays"
    );
    assert_code(&world, raws[1], Close::Duplicate);
}

// ---- Strangers ------------------------------------------------------------------------

/// Datagrams that nobody can answer, and first packets without a token.
#[test]
fn a_first_packet_gets_a_retry_and_nothing_is_kept() {
    let _lock = lock();
    let mut world = Net::new(34);
    world.add(&NODE);
    let to = world.hosts[A].at;
    let mut first = Vec::new();
    // A client that never hears the Retry.
    let raw = world.add_raw(&BAD, transport());
    world.raws[raw].dial(world.now, to);
    let now = world.now;
    first.extend(world.raws[raw].transmit(now));
    world.raws[raw].connection = None;
    let (_, packet) = &first[0];
    for host in 0..500 {
        let from = address(2000 + host);
        world.inject(from, to, packet.clone());
        world.run_for(5 * MS);
    }
    world.run_for(SECOND);
    assert!(world.links(A).is_empty());
    assert_eq!(world.nowhere.len(), 500);
    for (_, _, _, retry) in &world.nowhere {
        assert!(
            retry.len() * 3 < packet.len(),
            "{} for {}",
            retry.len(),
            packet.len()
        );
    }
    assert!(world.hosts[A].sent.iter().all(|s| s.3), "to a stranger");
    assert!(world.hosts[A].questions.is_empty());
    // In one turn there is room for a few, and the rest are dropped.
    world.nowhere.clear();
    world.with(A, |p, turn| {
        for host in 0..100 {
            p.receive(turn, address(4000 + host), packet);
        }
    });
    world.run_for(SECOND);
    let answered: Vec<_> = world.nowhere.iter().map(|(_, _, to, _)| *to).collect();
    let first = (0..STATELESS as u16).map(|host| address(4000 + host));
    assert_eq!(answered, first.collect::<Vec<_>>());
    // When those are sent, there is room again. What no node sends takes none.
    world.nowhere.clear();
    for host in 0..100 {
        world.with(A, |p, turn| {
            let from = address(3000 + host);
            p.receive(turn, from, packet);
            p.receive(turn, from, &packet[..1000]);
            p.receive(turn, from, &[0; 1453]);
        });
    }
    world.run_for(SECOND);
    assert_eq!(world.nowhere.len(), 100);
    // Where no node can be, none is.
    world.nowhere.clear();
    let nobody = [
        "10.0.0.1:51515",
        "[::1]:51515",
        "[ff02::1]:51515",
        "[fd00::9]:0",
    ];
    for from in nobody {
        let from: SocketAddr = from.parse().unwrap();
        world.with(A, |p, turn| p.receive(turn, from, packet));
    }
    world.run_for(SECOND);
    assert!(world.nowhere.is_empty());
}

/// Twenty addresses keep trying, each as a real node of the realm would.
/// The one that the locator knows gets in within 10 s all the same, and this
/// node reaches a peer itself.
#[test]
fn a_flood_of_strangers_leaves_a_place_for_the_known() {
    let _lock = lock();
    let mut world = Net::new(35);
    world.add(&NODE);
    world.add(&PEER);
    world.introduce(B, A);
    world.introduce(A, B);
    let to = world.hosts[A].at;
    // They never answer their own questions, so each holds its place for as
    // long as it may.
    let raws: Vec<_> = (0..20).map(|_| world.add_raw(&BAD, transport())).collect();
    for raw in &raws {
        world.raws[*raw].answers = false;
        world.raw(*raw, |r, now| r.dial(now, to));
    }
    let id = BAD.id;
    world.run_for(30 * SECOND);
    let signed = |w: &Net| {
        let asked = w.hosts[A].questions.iter();
        asked
            .filter(|(_, q)| matches!(q.ask, Ask::Signature(_)))
            .count()
    };
    assert_eq!(world.links(A).len(), 1, "one place is for strangers");
    assert_eq!(signed(&world), 1);
    let start = world.now;
    world.hold(B, A);
    assert!(world.run_until(10 * SECOND, |w| w.standing(A, B).is_some()));
    println!("a known peer took {} ms", (world.now - start) / MS);
    assert!(world.hosts[A].peers.standing(&id).is_none());
    // And with places that are free again at once, strangers get one
    // signature every 2 s.
    let mut world = Net::new(36);
    world.add(&NODE);
    world.add(&PEER);
    world.introduce(A, B);
    let raws: Vec<_> = (0..20).map(|_| world.add_raw(&BAD, transport())).collect();
    for _ in 0..20 {
        for raw in &raws {
            world.raws[*raw].answers = false;
            world.raw(*raw, |r, now| {
                if let Some((_, quic)) = &mut r.connection {
                    let now = aspis_quic::quinn_proto::time::Instant::from_origin(
                        std::time::Duration::from_nanos(now),
                    );
                    quic.close(now, VarInt::from_u32(0), bytes::Bytes::new());
                }
            });
            world.raw(*raw, |r, now| r.dial(now, to));
        }
        world.run_for(SECOND);
    }
    assert!((5..=11).contains(&signed(&world)), "{}", signed(&world));
    // Its own dialing has places of its own.
    let start = world.now;
    world.hold(A, B);
    assert!(world.run_until(10 * SECOND, |w| w.is_one(A, B)));
    println!("dialing took {} ms", (world.now - start) / MS);
}

/// A node that was let in has proved four addresses, as many as the locator
/// keeps, and has another. It dials from all of them without an end. It never answers its own questions, so that each handshake lasts, and
/// it begins again when one is over. It can't keep another out: neither while
/// the tree lists it nor after it was revoked.
#[test]
fn a_bad_node_with_many_addresses_keeps_nobody_out() {
    let _lock = lock();
    for (revoked, configured) in [(false, false), (true, false), (true, true)] {
        let mut world = Net::new(49);
        world.add(&NODE);
        world.add(&PEER);
        world.introduce(A, B);
        world.introduce(B, A);
        let to = world.hosts[A].at;
        let raws = [(); 5].map(|()| world.add_raw(&BAD, transport()));
        let ip = |w: &Net| *location(w.raws[raws[0]].at).ip();
        if configured {
            let at = location(world.raws[raws[0]].at);
            let locator = &mut world.hosts[A].locator;
            locator.configure(BAD.id.authority(), at).unwrap();
        }
        // It is let in once.
        greet(&mut world, raws[0]);
        assert!(world.hosts[A].locator.knows(&ip(&world)));
        for raw in &raws[1..4] {
            let (at, now) = (location(world.raws[*raw].at), world.now);
            let locator = &mut world.hosts[A].locator;
            locator.proved(BAD.id.authority(), at, now).unwrap();
        }
        if revoked {
            world.change_tree(A, |tree| {
                tree.revoked.insert(BAD.id.as_octets().to_vec());
            });
            world.run_for(SECOND);
            assert!(world.links(A).is_empty());
            assert!(!world.hosts[A].locator.knows(&ip(&world)));
        }
        // Then it holds what it can for a minute, before the other comes.
        let attack = |world: &mut Net| {
            for raw in raws {
                let r = &mut world.raws[raw];
                r.answers = false;
                let over = r.lost.is_some() || r.connected || r.connection.is_none();
                world.raw(raw, |r, now| {
                    if over {
                        r.dial(now, to);
                    } else {
                        r.quic().ping();
                    }
                });
            }
        };
        let most = |world: &Net| {
            let of = |l: &aspis_rpc::peers::View| l.stage == Stage::Handshake && !l.dialed;
            world.links(A).into_iter().filter(of).count()
        };
        let mut held = 0;
        for _ in 0..120 {
            attack(&mut world);
            world.run_for(SECOND / 2);
            held = held.max(most(&world));
        }
        // A node's place and the strangers', or the strangers' alone.
        assert_eq!(held, if revoked { 1 } else { 2 });
        world.hold(B, A);
        let start = world.now;
        let mut joined = false;
        for _ in 0..40 {
            attack(&mut world);
            joined = world.run_until(SECOND / 2, |w| w.is_one(A, B));
            if joined {
                break;
            }
        }
        let time = (world.now - start) / MS;
        println!("revoked: {revoked}, configured: {configured}: {time} ms");
        assert!(joined, "{revoked}, {configured}: {}", world.shown(A));
    }
}

/// Anybody can show a node's old certificate, which the tree has revoked. So
/// that doesn't take the good node's place away.
#[test]
fn an_old_certificate_costs_a_good_node_nothing() {
    let _lock = lock();
    let mut world = Net::new(50);
    world.add(&NODE);
    let raw = world.add_raw(&PEER, transport());
    let good = address(700);
    let locator = &mut world.hosts[A].locator;
    let authority = peer().authority();
    locator.configure(authority, location(good)).unwrap();
    locator
        .proved(authority, location(address(701)), SECOND)
        .unwrap();
    world.hosts[A]
        .tree
        .revoked
        .insert(peer().as_octets().to_vec());
    let to = world.hosts[A].at;
    world.raw(raw, |r, now| r.dial(now, to));
    world.run_for(SECOND);
    assert!(world.raws[raw].lost.is_some() && world.hosts[A].tree.asked.len() == 1);
    for host in [700, 701] {
        assert!(world.hosts[A].locator.knows(location(address(host)).ip()));
    }
}

/// One signature is made at a time, and the one that waited longest is next.
#[test]
fn signatures_take_turns() {
    let _lock = lock();
    let mut world = Net::new(37);
    world.add(&NODE);
    world.add(&PEER);
    world.add(&BAD);
    for other in [1, 2] {
        world.introduce(A, other);
        world.introduce(other, A);
        world.hold(other, A);
    }
    world.hosts[A].replies = after(Some(2 * SECOND), Some(0), Some(0));
    world.hold(A, 1);
    world.hold(A, 2);
    let mut open = 0_usize;
    world.run_until(12 * SECOND, |w| {
        let h = &w.hosts[A];
        let asked = h.questions.iter();
        let asked = asked.filter(|(_, q)| matches!(q.ask, Ask::Signature(_)));
        open = open.max(asked.filter(|(at, _)| at + 2 * SECOND > w.now).count());
        false
    });
    assert_eq!(open, 1);
    assert!(world.standing(A, 1).is_some() && world.standing(A, 2).is_some());
}

// ---- Nobody ------------------------------------------------------------------------------

/// What production has until C36: a node without certificates. It answers
/// nothing, not even with a reset, and dials nobody.
#[test]
fn a_node_without_an_identity_is_silent() {
    let _lock = lock();
    let mut world = Net::pair(38);
    world.with(B, |p, _| p.set_credentials(None).unwrap());
    let own = world.with(B, |p, _| p.own());
    assert_eq!(own, None);
    world.hold(A, B);
    world.hold(B, A);
    let to = world.hosts[B].at;
    for length in [1, 40, 1200, 1452] {
        for first in [0x40, 0xc0, 0xff] {
            let mut noise = vec![first; length];
            noise[length / 2] = 0;
            world.inject(address(900), to, noise);
        }
    }
    world.run_for(60 * SECOND);
    assert!(world.hosts[B].sent.is_empty() && world.nowhere.is_empty());
    assert!(world.hosts[B].questions.is_empty() && world.hosts[B].events.is_empty());
    assert!(failures(&world, A).iter().all(|w| *w == Why::NoAnswer));
    assert_eq!(world.with(B, |p, turn| p.wake(turn.now)), None);
    // And then it is enrolled.
    world.with(B, |p, _| {
        p.set_credentials(Some(&PEER.credentials)).unwrap()
    });
    assert!(world.run_until(70 * SECOND, |w| w.is_one(A, B)));
}

/// The product's own stand-ins, until C30a and C36 bring the real ones: no
/// identity, no key, no date, and a tree that lists nothing.
#[test]
fn production_has_nobody_and_refuses_everybody() {
    use aspis_rpc::peers::{Clock, Identity};
    let _lock = lock();
    assert!(Nobody.credentials().is_none() && Clock::now(&mut Nobody).is_none());
    assert_eq!(Nobody.sign(&[0; 64]), None);
    // Even with certificates and a date, that tree lets nobody in.
    for dials in [A, B] {
        let mut world = Net::pair(39);
        world.hosts[A].replies = Box::new(|_, _, answer| match answer {
            Answer::Tree(_) => vec![],
            other => vec![(0, other)],
        });
        world.want(dials, 1 - dials, SECOND / 2);
        let asks = |w: &Net| {
            let mut asked = w.hosts[A].questions.iter().map(|(_, q)| q.clone());
            asked.rfind(|q| matches!(q.ask, Ask::Tree(_)))
        };
        assert!(world.run_until(SECOND, |w| asks(w).is_some()));
        let question = asks(&world).unwrap();
        let answer = ask::answer(&question.ask, &mut Nobody, &mut Nobody, &mut Nobody);
        assert!(world.with(A, |p, turn| p.answer(turn, question.number, answer)));
        world.run_for(SECOND);
        assert!(world.links(A).is_empty() && world.links(B).is_empty());
        if dials == A {
            let why = Why::Certificate(PathError::CaNotListed);
            assert_eq!(failures(&world, A), [why]);
        }
    }
}

#[test]
fn credentials_are_a_nodes_of_the_realm() {
    let mut locator = aspis_net::locator::Locator::new(SECOND);
    let mut rng = Rng::new(40);
    let mut turn = Turn {
        now: 0,
        random: &mut |out| rng.fill(out),
        locator: &mut locator,
    };
    let mut peers = Peers::new(Quic, &mut turn);
    let mut try_with = |chain: Vec<Vec<u8>>, realm| {
        let mut who = NODE.credentials.clone();
        who.chain = chain;
        who.realm = realm;
        peers.set_credentials(Some(&who)).map(|_| peers.own())
    };
    let ca = golden("rpc-ca.cer").to_vec();
    let node = golden("node.cer").to_vec();
    assert_eq!(
        try_with(vec![node.clone(), ca.clone()], realm()),
        Ok(Some(NODE.id))
    );
    for file in [
        "workload.cer",
        "server.cer",
        "tree.cer",
        "genesis.cer",
        "root.cer",
    ] {
        let chain = vec![golden(file).to_vec(), ca.clone()];
        assert_eq!(try_with(chain, realm()), Err(BadCredentials), "{file}");
    }
    let partner = aspis_x509::RealmDomain::parse("partner.test").unwrap();
    assert_eq!(try_with(vec![node, ca], partner), Err(BadCredentials));
    assert_eq!(try_with(vec![], realm()), Err(BadCredentials));
    assert_eq!(try_with(vec![vec![1, 2, 3]], realm()), Err(BadCredentials));
    assert_eq!(peers.own(), Some(NODE.id), "a failure changes nothing");
}

#[test]
fn a_node_that_shuts_down_says_so() {
    let _lock = lock();
    let mut world = joined(41);
    world.with(A, |p, turn| p.shut_down(turn));
    world.run_for(SECOND);
    assert!(world.links(A).is_empty() && world.links(B).is_empty());
    let lost = Event::Ended { node: NODE.id };
    assert_eq!(world.events(B).last(), Some(&lost));
    let sent = world.hosts[A].sent.len();
    world.want(B, A, 5 * SECOND);
    world.run_for(30 * SECOND);
    assert_eq!(
        world.hosts[A].sent.len(),
        sent,
        "it answers nothing any more"
    );
    assert_eq!(world.hosts[A].at.port(), PORT);
}

/// A node that was restored from a snapshot: another copy of it may have the
/// same keys and packet numbers.
#[test]
fn a_node_that_forgets_everything_says_nothing_of_it() {
    let _lock = lock();
    let mut world = joined(42);
    let sent = world.hosts[A].sent.len();
    let id = PEER.id;
    world.with(A, |p, turn| {
        p.hold(id, false).unwrap();
        // The words that end the connection are waiting to be sent.
        p.shut_down(turn);
        p.forget(turn);
    });
    assert_eq!(world.hosts[A].sent.len(), sent);
    assert!(world.links(A).is_empty());
    let lost = Event::Ended { node: PEER.id };
    assert_eq!(world.events(A).last(), Some(&lost));
    // It has certificates again, and knows nothing of what the peer still
    // has: a stateless reset under the new key says nothing to anybody.
    world.credentials(A, true);
    world.hold(B, A);
    assert!(world.run_until(30 * SECOND, |w| w.hosts[A].sent.len() > sent));
    assert!(world.links(A).is_empty());
    assert!(world.hosts[A].sent[sent].3);
    // It listens as before.
    assert!(world.run_until(200 * SECOND, |w| w.is_one(A, B)));
    world.with(A, |p, turn| p.forget(turn));
    assert!(world.run_until(200 * SECOND, |w| w.is_one(A, B)));
}
