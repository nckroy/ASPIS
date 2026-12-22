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
    COMING, CONNECTIONS, DIALED, FRAMES, HEAP, PAGE, PEERS, SECOND, WANTED,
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
    let at = world.raws[raw].at;
    let view = world.links(A).into_iter().find(|l| l.remote == at);
    let view = view.unwrap();
    let kept = view.stats.reassembly;
    assert!(kept.chunks >= 500 && kept.waste > 16 * KIB, "{kept:?}");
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

#[test]
fn every_limit_at_once() {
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
            assert!(world.run_until(SECOND, |w| w.raws[raw].connected));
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

    // Handshakes that wait for the date, whose chains are as long as can be.
    world.hosts[A].replies = after(Some(0), None, None);
    for n in 2..2 + DIALED {
        // Whoever is there has the same long chain.
        let raw = world.add_raw(with_a_long_chain(node(n)), hostile());
        let at = location(world.raws[raw].at);
        let mut locator = aspis_net::locator::Locator::new(SECOND);
        locator.configure(node(n).id.authority(), at).unwrap();
        world.hosts[A].locator = locator;
        world.with(A, |peers, turn| {
            peers.want(node(n).id, turn.now + SECOND).unwrap();
            peers.run(turn);
        });
    }
    let who = with_a_long_chain(node(PEERS));
    for _ in 0..COMING {
        let raw = known(&mut world, who);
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
    let every = COMING + DIALED;
    let come = world.run_until(3 * SECOND, |w| asked(w) == every);
    assert!(come, "{} of {every}: {}", asked(&world), world.shown(A));
    assert_eq!(world.links(A).len(), CONNECTIONS + every);
    assert_eq!(greeted(&world), CONNECTIONS);
    let all = shown("and with handshakes");

    let one = (full.live - idle.live) / CONNECTIONS / KIB;
    let handshake = (all.live - full.live) / every / KIB;
    eprintln!("one connection's windows {one} KiB, one handshake {handshake} KiB");
    let later = CONNECTIONS * SENDING + PEERS * FRAMES + every * AHEAD;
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
