// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whole connections between two nodes, over a network in memory whose time
//! is a number.

mod common;

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use aspis_quic::config;
use aspis_quic::quinn_proto::{self, ConnectError, Dir, Endpoint, ReadError, Side};
use aspis_quic::session::initial_keys;
use aspis_quic::{Answer, Identity};
use common::net::{AT_ONCE, CLIENT, LATENCY, Log, Net, Peer, Plan, Reply, SERVER, lock};
use common::ours::{Node, glue};
use zeroize::Zeroizing;

fn net(client: Plan, server: Plan) -> Net<Node, Node> {
    let [a, b] = Peer::pair();
    Net::new(
        Node::new("client", &a, &b, client, |_| {}),
        Node::new("server", &b, &a, server, |_| {}),
    )
}

const MIB: usize = 1 << 20;

#[test]
fn a_round_trip() {
    let _lock = lock();
    net(CLIENT, SERVER).round_trip().unwrap();
}

#[test]
fn a_round_trip_of_1_mib_with_key_updates() {
    let _lock = lock();
    for of_client in [true, false] {
        let client = Plan {
            payload: MIB,
            key_update: of_client,
            ..CLIENT
        };
        let server = Plan {
            key_update: !of_client,
            ..SERVER
        };
        net(client, server).round_trip().unwrap();
    }
}

#[test]
fn a_round_trip_with_retry() {
    let _lock = lock();
    let retry = Plan {
        retry: true,
        ..SERVER
    };
    let mut net = net(CLIENT, retry);
    net.round_trip().unwrap();
    assert!(log(&net.server).retried);
}

/// The server alone shows certificates, also when some of the first packets
/// are lost: a ClientHello never fits one.
#[test]
fn a_round_trip_of_a_client_without_certificates() {
    let _lock = lock();
    let (a, b) = (Peer::stranger(), Peer::three());
    for drop_every in [None, Some(2), Some(3), Some(5)] {
        let mut net = Net::new(
            Node::new("client", &a, &b, CLIENT, |_| {}),
            Node::new("server", &b, &a, SERVER, |_| {}),
        );
        net.drop_every = drop_every;
        net.round_trip().unwrap();
        let asked = [log(&net.client), log(&net.server)].map(|l| l.questions.len());
        assert_eq!(asked, [1, 1]);
        let (_, client) = net.client.connection.as_ref().unwrap();
        assert!(client.crypto_session().peer_identity().is_some());
        let (_, server) = net.server.connection.as_ref().unwrap();
        assert!(server.crypto_session().peer_identity().is_none());
    }
}

/// Forty streams with a short piece each in every packet, more than half a
/// window under way, one datagram of two lost, and nobody who reads: the
/// most gaps that a peer makes who means well. A connection with over 512 of
/// them is ended.
#[test]
fn a_peer_that_means_well_makes_few_gaps() {
    const ROUNDS: usize = 32;
    let _lock = lock();
    let quiet = Plan {
        payload: 0,
        ..CLIENT
    };
    let mut net = net(quiet, SERVER);
    net.connect();
    net.run_until(Net::both_connected).unwrap();
    net.drop_every = Some(2);
    let (_, client) = net.client.connection.as_mut().unwrap();
    let mut streams = Vec::new();
    for dir in [Dir::Bi, Dir::Uni] {
        streams.extend(std::iter::from_fn(|| client.streams().open(dir)));
    }
    assert_eq!(streams.len(), 40);
    let most = Cell::new(0);
    for round in 0..=ROUNDS {
        let (_, client) = net.client.connection.as_mut().unwrap();
        for id in streams.iter().filter(|_| round < ROUNDS) {
            assert_eq!(client.send_stream(*id).write(&[7; 100]), Ok(100));
        }
        // And in the end until everything has come.
        let wait = if round < ROUNDS { 1 } else { 10_000 };
        let end = net.now + Duration::from_millis(wait);
        net.run_until(|net| {
            let (_, server) = net.server.connection.as_ref().unwrap();
            most.set(most.get().max(server.stats().reassembly.chunks));
            net.now >= end
        })
        .unwrap();
    }
    let (_, server) = net.server.connection.as_ref().unwrap();
    let stats = server.stats();
    let kept = stats.reassembly;
    println!("at most {} pieces, and then {kept:?}", most.get());
    assert!(log(&net.client).lost.is_none() && log(&net.server).lost.is_none());
    // Everything came, with what was sent twice, and nothing was in vain.
    assert!(stats.udp_rx.bytes > 40 * 100 * ROUNDS as u64);
    // Pieces that follow each other count here too, since nothing had to be
    // compacted. 277 were measured.
    assert!(most.get() < 512, "{}", most.get());
    assert_eq!(kept.compactions, 0);
}

/// An end asks the other to stop, and goes on reading. So it learns whether
/// the other had said all of it: then the end comes, and else a reset.
#[test]
fn a_stream_that_is_asked_to_stop_is_still_read() {
    let _lock = lock();
    let stop = quinn_proto::VarInt::from_u32(5);
    for whole in [true, false] {
        let quiet = Plan {
            payload: 0,
            ..CLIENT
        };
        let mut net = net(quiet, SERVER);
        net.connect();
        net.run_until(Net::both_connected).unwrap();
        let got = |n: &Node| n.connection.as_ref().unwrap().1.stats().frame_rx;
        let (_, client) = net.client.connection.as_mut().unwrap();
        let id = client.streams().open(Dir::Uni).unwrap();
        assert_eq!(client.send_stream(id).write(&[7; 100]), Ok(100));
        net.run_until(|n| got(&n.server).stream > 0).unwrap();
        let (_, server) = net.server.connection.as_mut().unwrap();
        assert_eq!(server.streams().accept(Dir::Uni), Some(id));
        server.recv_stream(id).ask_to_stop(stop).unwrap();
        // The rest crosses it.
        let (_, client) = net.client.connection.as_mut().unwrap();
        assert_eq!(client.send_stream(id).write(&[7; 100]), Ok(100));
        if whole {
            client.send_stream(id).finish().unwrap();
        }
        net.run_until(|n| got(&n.client).stop_sending > 0).unwrap();
        if !whole {
            let (_, client) = net.client.connection.as_mut().unwrap();
            assert_eq!(client.send_stream(id).stopped(), Ok(Some(stop)));
            client.send_stream(id).reset(stop).unwrap();
            net.run_until(|n| got(&n.server).reset_stream > 0).unwrap();
        }
        let (_, server) = net.server.connection.as_mut().unwrap();
        let mut stream = server.recv_stream(id);
        let mut chunks = stream.read(true).unwrap();
        if whole {
            let mut len = 0;
            while let Some(chunk) = chunks.next(200).unwrap() {
                len += chunk.bytes.len();
            }
            assert_eq!(len, 200);
        } else {
            assert_eq!(chunks.next(200), Err(ReadError::Reset(stop)));
        }
        let _ = chunks.finalize();
        // Nothing is left to ask.
        let again = server.recv_stream(id).ask_to_stop(stop);
        assert!(again.is_err());
    }
}

#[test]
fn a_round_trip_with_loss() {
    let _lock = lock();
    let big = Plan {
        payload: MIB,
        ..CLIENT
    };
    let retry = Plan {
        retry: true,
        ..SERVER
    };
    let mut net = net(big, retry);
    net.drop_every = Some(9);
    net.round_trip().unwrap();
}

/// Any one datagram of the client's may be lost. When it has a piece of the
/// certificates, the server can't read the 1-RTT packets behind it, so no
/// acknowledgment makes room for the piece in a full congestion window: a
/// probe has to take it along (`PATCHES.md`, "Fixes put in by hand").
#[test]
fn a_lost_piece_of_the_handshake_goes_before_a_full_window() {
    let _lock = lock();
    let big = Plan {
        payload: MIB,
        ..CLIENT
    };
    for lost in 0..24 {
        let mut net = net(big, SERVER);
        let mut number = 0;
        net.tamper = Some(Box::new(move |to_server, packet| {
            number += usize::from(to_server);
            let gone = to_server && number == lost + 1;
            if gone { vec![] } else { vec![packet.to_vec()] }
        }));
        let start = net.now;
        net.round_trip()
            .unwrap_or_else(|e| panic!("without datagram {lost}: {e}"));
        let took = net.now - start;
        assert!(took < Duration::from_secs(10), "{lost}: {took:?}");
    }
}

/// The same seeds and the same times give the same datagrams, so a failure
/// can be run again.
#[test]
fn the_same_connection_twice_is_the_same_octets() {
    let _lock = lock();
    let run = || {
        let big = Plan {
            payload: 50_000,
            ..CLIENT
        };
        let mut net = net(big, SERVER);
        net.drop_every = Some(9);
        net.round_trip().unwrap();
        net.sent
    };
    let first = run();
    assert!(first.len() > 50);
    assert!(run() == first);
}

fn last_answer(net: &Net<Node, Node>) -> Duration {
    let logs = [log(&net.client), log(&net.server)];
    let answers = logs.iter().flat_map(|log| &log.answers);
    answers.map(|(at, _)| *at).max().expect("an answer")
}

fn log(node: &Node) -> &Log {
    common::net::End::log(node)
}

/// Unproven thing (a) of the plan: a handshake goes on when an answer comes
/// and no packet does. Every question, alone and all together, is answered
/// after 0, 1 and 15 seconds.
#[test]
fn a_late_answer_moves_the_handshake_in_its_own_turn() {
    let _lock = lock();
    for seconds in [0, 1, 15] {
        for late in [0b0001, 0b0010, 0b0100, 0b1000, 0b1111_u8] {
            for (retry, drop_every) in [(false, None), (true, Some(9))] {
                let case = format!("{seconds} s, {late:04b}, loss {drop_every:?}");
                let reply = |bit: u8| {
                    if late & bit != 0 {
                        Reply::After(Duration::from_secs(seconds))
                    } else {
                        AT_ONCE
                    }
                };
                let client = Plan {
                    sign: reply(1),
                    verdict: reply(2),
                    ..CLIENT
                };
                let server = Plan {
                    sign: reply(4),
                    verdict: reply(8),
                    retry,
                    ..SERVER
                };
                let mut net = net(client, server);
                net.drop_every = drop_every;
                net.connect();
                net.run_until(|net| net.both_connected() || log(&net.client).lost.is_some())
                    .expect(&case);
                assert!(net.both_connected(), "{case}: {:?}", log(&net.client));
                for node in [&net.client, &net.server] {
                    let log = log(node);
                    assert_eq!((log.questions.len(), log.answers.len()), (2, 2), "{case}");
                    // The next flight, the next question or the connection
                    // comes at once.
                    assert!(log.answers.iter().all(|(_, moved)| *moved), "{case}");
                }
                let after = net.now - last_answer(&net);
                let limit = if drop_every.is_some() {
                    Duration::from_secs(20)
                } else {
                    2 * LATENCY
                };
                assert!(after <= limit, "{case}: {after:?}");
            }
        }
    }
}

/// An answer that never comes leaves nothing behind: the connection ends by
/// its idle time.
#[test]
fn an_answer_that_never_comes_ends_by_the_idle_time() {
    let _lock = lock();
    let never = Reply::Never;
    for (client, server) in [
        (
            Plan {
                sign: never,
                ..CLIENT
            },
            SERVER,
        ),
        (
            Plan {
                verdict: never,
                ..CLIENT
            },
            SERVER,
        ),
        (
            CLIENT,
            Plan {
                sign: never,
                ..SERVER
            },
        ),
        (
            CLIENT,
            Plan {
                verdict: never,
                ..SERVER
            },
        ),
    ] {
        let mut net = net(client, server);
        net.connect();
        let lost = |net: &Net<Node, Node>| {
            log(&net.client).lost.is_some() && log(&net.server).lost.is_some()
        };
        net.run_until(lost).unwrap();
        assert!(!net.both_connected());
        assert!(net.now < Duration::from_secs(120), "{:?}", net.now);
        for node in [&net.client, &net.server] {
            assert_eq!(log(node).lost.as_deref(), Some("timed out"));
        }
    }
}

#[test]
fn a_refusal_reaches_the_other_end() {
    let _lock = lock();
    let refuse = Reply::Refuse;
    for (client, server, reason) in [
        (
            Plan {
                sign: refuse,
                ..CLIENT
            },
            SERVER,
            "80",
        ),
        (
            Plan {
                verdict: refuse,
                ..CLIENT
            },
            SERVER,
            "49",
        ),
        (
            CLIENT,
            Plan {
                sign: refuse,
                ..SERVER
            },
            "80",
        ),
        (
            CLIENT,
            Plan {
                verdict: refuse,
                ..SERVER
            },
            "49",
        ),
    ] {
        let mut net = net(client, server);
        net.connect();
        let lost = |net: &Net<Node, Node>| {
            log(&net.client).lost.is_some() && log(&net.server).lost.is_some()
        };
        net.run_until(lost).unwrap();
        // One end says why, and the other hears it at once.
        assert!(net.now < Duration::from_secs(5), "{:?}", net.now);
        let reasons = [&net.client, &net.server].map(|n| log(n).lost.clone().unwrap());
        let known = reasons.iter().filter(|r| r.contains(reason)).count();
        assert_eq!(known, 2, "{reasons:?}");
    }
}

/// A server whose key isn't the approved one.
#[test]
fn a_wrong_key_is_refused() {
    let _lock = lock();
    let [a, b] = Peer::pair();
    // The server shows its own chain and signs with the other's key.
    let impostor = Arc::new(Peer {
        key: Peer::first_key(),
        chain: b.chain.clone(),
    });
    let mut net = Net::new(
        Node::new("client", &a, &b, CLIENT, |_| {}),
        Node::new("server", &impostor, &a, SERVER, |_| {}),
    );
    let [client, _] = net.failure();
    assert!(client.unwrap().contains("51"));
}

#[test]
fn an_answer_after_the_end_does_nothing() {
    let _lock = lock();
    let slow = Plan {
        sign: Reply::Never,
        ..CLIENT
    };
    let mut net = net(slow, SERVER);
    net.connect();
    net.run_until(|net| log(&net.client).questions.len() == 2)
        .unwrap();
    let question = log(&net.client).questions[1].1.clone();
    let [a, b] = Peer::pair();
    let now = net.now;
    let (_, connection) = net.client.connection.as_mut().unwrap();
    connection.close(glue::instant(now), 0u32.into(), bytes::Bytes::new());
    glue::answer(connection, now, a.answer(&question, &b));
    // Nor does something that isn't an answer.
    connection.handshake_answer(glue::instant(now), Box::new(7));
    assert!(connection.is_closed());
    net.run_until(|net| common::net::End::drained(&net.client))
        .unwrap();
    let (_, connection) = net.client.connection.as_mut().unwrap();
    glue::answer(connection, net.now, a.answer(&question, &b));
    assert_eq!(connection.poll_timeout(), None);
    let mut packet = Vec::new();
    let sent = connection.poll_transmit(glue::instant(net.now), 1, &mut packet);
    assert!(sent.is_none());
}

/// The parts of the first packet of a datagram that an attacker reads: the
/// connection IDs that it goes to and comes from.
fn connection_ids(datagram: &[u8]) -> (&[u8], &[u8]) {
    assert!(datagram[0] & 0x80 != 0, "a long header");
    let (to, rest) = datagram[6..].split_at(usize::from(datagram[5]));
    (to, &rest[1..=usize::from(rest[0])])
}

/// A server's Initial packet with these frames, which anybody on the way can
/// write: its keys come from the client's first connection ID.
fn forge_initial(first_cid: &[u8], to: &[u8], from: &[u8], frames: &[u8]) -> Vec<u8> {
    // Later than any the server uses here, and close enough that the
    // client still reads the server's short packet numbers.
    let number = 40_u32;
    let length = (frames.len() + 4 + 16) as u16 | 0x4000;
    let mut packet = vec![0xc3, 0, 0, 0, 1, to.len() as u8];
    packet.extend(to);
    packet.push(from.len() as u8);
    packet.extend(from);
    packet.push(0);
    packet.extend(length.to_be_bytes());
    let offset = packet.len();
    packet.extend(number.to_be_bytes());
    let header = packet.len();
    packet.extend(frames);
    packet.extend([0; 16]);
    let keys = initial_keys(first_cid, Side::Server);
    keys.packet
        .local
        .encrypt(number.into(), &mut packet, header);
    keys.header.local.encrypt(offset, &mut packet);
    packet
}

/// RUSTSEC-2026-0285, as an attacker on the way would do it: a message in
/// an Initial packet of its own, right behind the server's ServerHello.
#[test]
fn a_forged_message_behind_the_server_hello_ends_the_handshake() {
    let _lock = lock();
    // The ServerHello has the same length each time.
    const SERVER_HELLO: u16 = 1178;
    let [high, low] = (SERVER_HELLO | 0x4000).to_be_bytes();
    let mut forged = vec![0x06, high, low, 6, 8, 0, 0, 2, 0, 0];
    forged.resize(40, 0);
    // A PING, to see that the client takes such a packet at all.
    let mut harmless = vec![0x01];
    harmless.resize(40, 0);
    for (frames, goes_on) in [(harmless, true), (forged, false)] {
        // With Retry, the server sends all it has at once.
        let retry = Plan {
            retry: true,
            ..SERVER
        };
        let mut net = net(CLIENT, retry);
        let mut first_cid = None;
        let done = Rc::new(Cell::new(false));
        let sent = done.clone();
        net.tamper = Some(Box::new(move |to_server, datagram| {
            let is_retry = datagram[0] & 0xf0 == 0xf0;
            if sent.get() || is_retry {
                return vec![datagram.to_vec()];
            }
            if to_server {
                first_cid = Some(connection_ids(datagram).0.to_vec());
            } else if let Some(first_cid) = &first_cid {
                sent.set(true);
                let (to, from) = connection_ids(datagram);
                let forged = forge_initial(first_cid, to, from, &frames);
                return vec![forged, datagram.to_vec()];
            }
            vec![datagram.to_vec()]
        }));
        net.connect();
        net.run_until(|net| log(&net.client).lost.is_some() || net.both_connected())
            .unwrap();
        assert!(done.get());
        // Past the ServerHello the client asks about the server.
        assert_eq!(log(&net.client).questions.is_empty(), !goes_on);
        if !goes_on {
            let lost = log(&net.client).lost.clone().unwrap();
            assert!(lost.contains("under keys that were changed"), "{lost}");
        }
    }
}

/// Two handshakes with one seed would have the same keys.
#[test]
fn a_seed_is_used_once() {
    let _lock = lock();
    let [me, _] = Peer::pair();
    let identity = Arc::new(Identity::new(me.chain.clone(), glue::ALPN).unwrap());
    let seeds = config::EndpointSeeds {
        generator: Zeroizing::new([1; 32]),
        connection_ids: Zeroizing::new([2; 32]),
        reset_key: Zeroizing::new([3; 32]),
    };
    let mut endpoint = Endpoint::new(Arc::new(config::endpoint(seeds)), None, true, None);
    let transport = Arc::new(config::transport());
    let config = config::client(identity, Zeroizing::new([4; 32]), transport);
    let mut connect = || {
        let to = "[::1]:2".parse().unwrap();
        let now = glue::instant(Duration::ZERO);
        endpoint.connect(now, config.clone(), to, "node.invalid")
    };
    assert!(connect().is_ok());
    let again: Result<_, ConnectError> = connect().map(|_| ());
    assert!(again.is_err());
}

/// The version of quinn that these tests are for, and the one kind of
/// answer that its session takes.
#[test]
fn an_answer_is_ours_alone() {
    let _lock = lock();
    let mut net = net(
        Plan {
            sign: Reply::Never,
            ..CLIENT
        },
        SERVER,
    );
    net.connect();
    net.run_until(|net| log(&net.client).questions.len() == 2)
        .unwrap();
    let now = glue::instant(net.now);
    let (_, connection) = net.client.connection.as_mut().unwrap();
    let stale = Answer::Refused { question: [0; 32] };
    connection.handshake_answer(now, Box::new(stale));
    assert!(!connection.is_closed() && connection.poll().is_none());
    connection.handshake_answer(now, Box::new("not an answer"));
    assert!(connection.is_closed());
    let lost = connection.poll();
    assert!(matches!(
        lost,
        Some(quinn_proto::Event::ConnectionLost { .. })
    ));
}
