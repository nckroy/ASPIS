// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap the network server's engine takes with every limit full at
//! once by peers that don't mean well, over real TLS, and whether
//! [`HEAP`] is enough for it (C29). A full heap ends the process.
//!
//! It is its own test binary, with one test, so no other test's allocations
//! are counted. Only what the engine allocates counts: the model network,
//! which is `crates/rpc`'s own, says when it calls into the engine.

#[path = "../../../crates/x509/tests/common/mod.rs"]
mod common;
#[path = "../../../crates/rpc/tests/nodes/mod.rs"]
mod nodes;
#[path = "peers/realm.rs"]
mod realm;

use std::sync::{Arc, Mutex};

use aspis_quic::MAX_HANDSHAKE_OCTETS;
use aspis_quic::config::{CONNECTION_WINDOW, STREAM_WINDOW, transport};
use aspis_quic::quinn_proto::congestion::NewRenoConfig;
use aspis_quic::quinn_proto::{Dir, StreamId, TransportConfig};
use aspis_rpc::peers::limits::{
    COMING, CONNECTIONS, DIALED, FRAMES, FROM_STRANGERS, HEAP, PAGE, PEERS, SECOND, WANTED,
};
use aspis_rpc::peers::{Ask, Stage};
use nodes::*;
use realm::node;

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::unlimited();

type Net = World<Real>;
const A: usize = 0;
const KIB: usize = 1024;

/// What a connection keeps of what it is to send, at most, when nothing of it
/// is acknowledged: the most of `quic_heap`'s "and nothing is acknowledged"
/// less that of "all that may come". The engine sends nothing yet but its
/// hello (step 4 of C29).
const SENDING: usize = (459 - 260) * KIB;

/// What a handshake can be made to keep besides, of CRYPTO data behind a
/// gap: as much as `crypto_buffer_size` allows, with quinn's 8 KiB of waste
/// and 64 pieces (`third_party/quinn-proto/PATCHES.md`). It is computed.
const AHEAD: usize = MAX_HANDSHAKE_OCTETS + (8 + 5) * KIB;

#[derive(Clone, Copy, Default)]
struct Count {
    before: usize,
    live: usize,
    peak: usize,
}

/// Counts what host `A`'s engine allocates.
fn meter(world: &mut Net) -> Arc<Mutex<Count>> {
    let count = Arc::new(Mutex::new(Count::default()));
    let of = count.clone();
    world.calls = Some(Box::new(move |host, before| {
        if host != A {
            return;
        }
        let mut c = of.lock().unwrap();
        let now = fuzz_alloc::live();
        if before {
            c.before = now;
            fuzz_alloc::reset_peak();
        } else {
            c.peak = c.peak.max(c.live + fuzz_alloc::peak() - c.before);
            c.live = c.live + now - c.before;
        }
    }));
    count
}

/// A peer that fills packets with padding, and waits for no
/// acknowledgment. It has no limit on what it remembers itself.
fn hostile() -> TransportConfig {
    let mut transport = transport();
    let mut reno = NewRenoConfig::default();
    reno.initial_window(10 << 20);
    transport.congestion_controller_factory(Arc::new(reno));
    transport.pad_to_mtu(true).mtu_discovery_config(None);
    transport.max_unacked_packets(usize::MAX);
    transport
}

/// Adds a peer of this node's at an address that `A` knows.
fn known(world: &mut Net, who: &'static Who) -> usize {
    let raw = world.add_raw(who, hostile());
    let at = location(world.raws[raw].at);
    let locator = &mut world.hosts[A].locator;
    locator.configure(who.id.authority(), at).unwrap();
    raw
}

/// This peer says PING so many times, and each comes in a packet of its own.
fn ping(world: &mut Net, raw: usize, times: usize) {
    let mut clock = world.now;
    for _ in 0..times {
        clock += 2000;
        let r = &mut world.raws[raw];
        r.quic().ping();
        let (at, sent) = (r.at, r.transmit(clock));
        for (_, octets) in sent {
            world.with(A, |peers, turn| peers.receive(turn, at, &octets));
        }
    }
}

/// Writes these octets, and has the packets arrive or not. quinn paces what
/// it sends, so `clock`, the peer's own, goes on by a few microseconds.
fn write(
    world: &mut Net,
    raw: usize,
    clock: &mut u64,
    (id, length): (StreamId, usize),
    arrives: bool,
) {
    let r = &mut world.raws[raw];
    let written = r.quic().send_stream(id).write(&vec![b'x'; length]);
    assert_eq!(written, Ok(length));
    let mut sent = Vec::new();
    for _ in 0..1000 {
        *clock += 2000;
        sent.extend(r.transmit(*clock));
        let octets: usize = sent.iter().map(|(_, o)| o.len()).sum();
        if octets > length {
            break;
        }
    }
    assert!(!sent.is_empty(), "nothing was sent");
    let at = r.at;
    for (_, octets) in sent.iter().filter(|_| arrives) {
        world.with(A, |peers, turn| peers.receive(turn, at, octets));
    }
}

/// Every limit for what comes in, at once: windows that are full, nearly as
/// many gaps as a connection takes, and packets that one octet keeps.
/// Nothing of it can be read, since the first octet of each stream is
/// missing.
fn fill(world: &mut Net, raw: usize) {
    // It never hears that anything has come, so it sends nothing again.
    world.tap = Some(Box::new(|_, _| false));
    let streams: Vec<_> = [Dir::Bi, Dir::Uni]
        .into_iter()
        .flat_map(|dir| {
            let quic = world.raws[raw].quic();
            std::iter::from_fn(|| quic.streams().open(dir)).collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(streams.len(), 40);
    let (large, small) = streams.split_at(2);
    let window = CONNECTION_WINDOW as usize - 2 * KIB;
    let half = STREAM_WINDOW as usize;
    let mut clock = world.now;
    for (id, length) in large.iter().zip([half, window - half]) {
        write(world, raw, &mut clock, (*id, 1), false);
        write(world, raw, &mut clock, (*id, length - 1), true);
    }
    // The windows are 112 pieces, each as long as its packet, and 512 are
    // allowed.
    for i in 0..395 {
        let id = small[i % small.len()];
        write(world, raw, &mut clock, (id, 1), false);
        write(world, raw, &mut clock, (id, 1), true);
    }
    // This node acknowledges these, and nobody says that that came.
    ping(world, raw, 200);
    let at = world.raws[raw].at;
    let view = world.links(A).into_iter().find(|l| l.remote == at);
    let view = view.unwrap();
    let kept = view.stats.reassembly;
    assert!(kept.chunks >= 500 && kept.waste > 16 * KIB, "{kept:?}");
    assert_eq!(view.stats.unacknowledged.others, 64);
    // It says no more. The engine waits for its hello.
    world.raws[raw].connection = None;
    world.tap = None;
}

/// The same node, with the longest chain that a handshake takes.
fn with_a_long_chain(who: &'static Who) -> &'static Who {
    let chain = who.chain();
    let used: usize = chain.iter().map(Vec::len).sum();
    // What is left of it is for the other messages: a signature and the
    // rest.
    let rest = MAX_HANDSHAKE_OCTETS - 6 * KIB - used;
    let mut shows = chain.to_vec();
    shows.extend([vec![7; rest / 2], vec![7; rest / 2]]);
    Who {
        shows: Some(shows),
        ..Who::with(chain.to_vec(), key("peer"))
    }
    .kept()
}

/// The octets of a hello.
fn hello() -> Vec<u8> {
    use aspis_call::extension::Extensions;
    use aspis_call::header::{Info, RequestId};
    use aspis_rpc::message::{Head, Message, RequestHead};
    let frame = aspis_rpc::frame::Frame {
        caps: aspis_rpc::cap::Caps::NONE,
        message: Message {
            head: Head::Request(RequestHead {
                info: Info::default(),
                method: 0xff0a,
                remaining: std::num::NonZeroU64::new(SECOND).unwrap(),
                id: RequestId([1; 16]),
                session: 0,
                extensions: Extensions::default(),
            }),
            body: &[1; 16],
        },
    };
    let mut octets = [0; 200];
    let mut w = idl_rt::wire::Writer::new(&mut octets);
    frame.encode(&mut w).unwrap();
    w.written().to_vec()
}

/// A peer that this node has let in drops all that it sends, says PING again
/// and again, and opens streams, each of which is turned away. The node
/// remembers what it sent, and not without an end.
fn nothing_acknowledged_by_a_peer() {
    let mut world = Net::new(2);
    let count = meter(&mut world);
    world.add(&NODE);
    let to = world.hosts[A].at;
    let raw = known(&mut world, node(0));
    world.raw(raw, |r, now| r.dial(now, to));
    assert!(world.run_until(SECOND, |w| w.raws[raw].connected));
    world.raw(raw, |r, _| r.say(Dir::Uni, &hello(), true));
    world.run_for(SECOND);
    let stage = |w: &Net| w.links(A).first().map(|l| l.stage);
    assert_eq!(stage(&world), Some(Stage::Confirmed));
    let before = count.lock().unwrap().live;
    world.tap = Some(Box::new(|_, _| false));
    for _ in 0..30 {
        ping(&mut world, raw, 1000);
        // Every stream that it may still open.
        world.raw(raw, |r, _| {
            for dir in [Dir::Bi, Dir::Uni] {
                if let Some(id) = r.quic().streams().open(dir) {
                    r.quic().send_stream(id).write(b"x").unwrap();
                }
            }
        });
        world.run_for(SECOND / 10);
    }
    assert_eq!(stage(&world), Some(Stage::Confirmed));
    let grown = (count.lock().unwrap().live - before) / KIB;
    eprintln!("a peer that acknowledges nothing: {grown} KiB");
    assert!(grown <= 100, "{grown} KiB");
}

/// A stranger whose handshake waits for it, and who doesn't say that the
/// node's messages came: of them only the Retry and the first datagram do.
/// Returns the octets of such a handshake.
fn nothing_acknowledged_by_a_stranger() -> usize {
    let mut world = Net::new(3);
    let count = meter(&mut world);
    world.add(&NODE);
    let to = world.hosts[A].at;
    let raw = world.add_raw(&BAD, hostile());
    world.raws[raw].answers = false;
    let mut passed = 0;
    world.tap = Some(Box::new(move |_, _| {
        passed += 1;
        passed <= 2
    }));
    world.raw(raw, |r, now| r.dial(now, to));
    world.run_for(SECOND);
    let before = count.lock().unwrap().live;
    for second in 0..45 {
        ping(&mut world, raw, 500);
        world.run_for(SECOND);
        let lost = &world.raws[raw].lost;
        assert_eq!(world.links(A).len(), 1, "after {second} s: {lost:?}");
    }
    let all = count.lock().unwrap().live;
    let grown = all.saturating_sub(before) / KIB;
    eprintln!(
        "a stranger that acknowledges nothing: {grown} KiB more, {} in all",
        all / KIB
    );
    // How much of that is the handshake's own, and so comes with each.
    world.run_for(60 * SECOND);
    assert!(world.links(A).is_empty());
    let own = all - count.lock().unwrap().live;
    eprintln!("the handshake had {} KiB of it", own / KIB);
    assert!(grown <= 40, "{grown} KiB");
    own
}

#[test]
fn every_limit_at_once() {
    nothing_acknowledged_by_a_peer();
    let silent = nothing_acknowledged_by_a_stranger();
    let mut world = Net::new(1);
    let count = meter(&mut world);
    let shown = |name: &str| {
        let mut c = count.lock().unwrap();
        eprintln!("{name}: {} KiB, at most {} KiB", c.live / KIB, c.peak / KIB);
        let was = *c;
        c.peak = c.live;
        was
    };
    world.add(&NODE);
    let to = world.hosts[A].at;

    // Two connections of two of the peers, one of each other.
    let raws: Vec<_> = (0..CONNECTIONS)
        .map(|n| {
            let raw = known(&mut world, node(n % PEERS));
            world.raw(raw, |r, now| r.dial(now, to));
            // A node begins one in two seconds.
            assert!(world.run_until(4 * SECOND, |w| w.raws[raw].connected));
            world.run_for(SECOND / 10);
            raw
        })
        .collect();
    let greeted = |w: &Net| {
        let links = w.links(A).into_iter();
        links.filter(|l| l.stage == Stage::Greeted).count()
    };
    assert_eq!(greeted(&world), CONNECTIONS);
    let idle = shown("connections that say nothing");
    for raw in raws {
        fill(&mut world, raw);
    }
    assert_eq!(greeted(&world), CONNECTIONS, "{}", world.shown(A));
    let full = shown("with full windows");

    // Two that this node dialed. TLS is done, so they fill the windows too,
    // and only the hello is missing.
    for n in 2..2 + DIALED {
        let raw = world.add_raw(node(n), hostile());
        let at = location(world.raws[raw].at);
        let mut locator = aspis_net::locator::Locator::new(SECOND);
        locator.configure(node(n).id.authority(), at).unwrap();
        world.hosts[A].locator = locator;
        world.with(A, |peers, turn| {
            peers.want(node(n).id, turn.now + SECOND).unwrap();
            peers.run(turn);
        });
        let connected = world.run_until(SECOND, |w| w.raws[raw].connected);
        assert!(
            connected,
            "{n}: {} {:?}",
            world.shown(A),
            world.hosts[A].events.last()
        );
        world.run_for(SECOND / 10);
        fill(&mut world, raw);
    }
    let dialed = |w: &Net| {
        let links = w.links(A).into_iter();
        links.filter(|l| l.stage == Stage::Handshake).count()
    };
    assert_eq!(dialed(&world), DIALED);
    let dialed = shown("and dialed ones that don't say hello");

    // Handshakes that wait for the date, whose chains are as long as can be.
    world.hosts[A].replies = after(Some(0), None, None);
    let long = |n| with_a_long_chain(node(n));
    for n in 0..COMING {
        let raw = if n < FROM_STRANGERS {
            world.add_raw(long(PEERS), hostile())
        } else {
            known(&mut world, long(PEERS + n))
        };
        world.raw(raw, |r, now| r.dial(now, to));
    }
    // And as many others are wanted as can be.
    world.with(A, |peers, turn| {
        for n in DIALED..WANTED {
            let authority = aspis_object_id::Uuid::v8_from_hash(&[n as u8; 16]);
            let node = aspis_object_id::well_known::node_object(authority).unwrap();
            peers.want(node, turn.now + 100 * SECOND).unwrap();
        }
    });
    let start = world.hosts[A].questions.len();
    let asked = |w: &Net| {
        let asked = w.hosts[A].questions[start..].iter();
        asked.filter(|(_, q)| matches!(q.ask, Ask::Date)).count()
    };
    let come = world.run_until(3 * SECOND, |w| asked(w) == COMING);
    assert!(come, "{} of {COMING}: {}", asked(&world), world.shown(A));
    assert_eq!(world.links(A).len(), CONNECTIONS + DIALED + COMING);
    assert_eq!(greeted(&world), CONNECTIONS);
    let all = shown("and with handshakes");

    let one = (full.live - idle.live) / CONNECTIONS / KIB;
    let handshake = (all.live - dialed.live) / COMING;
    eprintln!(
        "one connection's windows {one} KiB, one handshake {} KiB",
        handshake / KIB
    );
    // A handshake costs more while nothing of it is acknowledged.
    let more = silent.saturating_sub(handshake);
    let later = CONNECTIONS * SENDING + PEERS * FRAMES + COMING * (AHEAD + more);
    let sum = all.peak + later;
    eprintln!(
        "with what isn't here: {} KiB, so {} KiB of heap",
        sum / KIB,
        sum.div_ceil(3) * 4 / KIB
    );
    // A quarter of the heap stays free, and a heap of 1 MiB less wouldn't do.
    assert!(sum <= HEAP / 4 * 3, "{} KiB is too little", HEAP / KIB);
    let less = HEAP - KIB * KIB;
    assert!(sum > less / 4 * 3, "{} KiB is enough", less / KIB);
    assert_eq!(HEAP % PAGE, 0);
}
