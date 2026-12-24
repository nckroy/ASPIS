// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap the network server's engine takes with every limit full at
//! once by peers that don't mean well, over real TLS and with its calls, and
//! whether [`HEAP`] is enough for it (C29). A full heap ends the process.
//!
//! It is its own test binary, with one test, so no other test's allocations
//! are counted. Only what the engine allocates counts: the model network,
//! which is `crates/rpc`'s own, says when it calls into the engine.
//!
//! **It counts twice:** the octets that were asked for, and what they take in
//! the process's own allocator, which puts a header before each block and
//! rounds it up ([`takes`]).

#[allow(clippy::duplicate_mod)] // Its `nodes` is this test's too.
#[path = "../../../crates/rpc/tests/callers/mod.rs"]
mod callers;
#[path = "peers_heap/calls.rs"]
mod calls;
#[path = "../../../crates/x509/tests/common/mod.rs"]
mod common;
#[path = "../../../crates/rpc/tests/nodes/mod.rs"]
mod nodes;
#[path = "peers/realm.rs"]
mod realm;

use std::sync::{Arc, Mutex};

use aspis_quic::MAX_HANDSHAKE_OCTETS;
use aspis_quic::config::{STREAM_WINDOW, transport};
use aspis_quic::quinn_proto::congestion::NewRenoConfig;
use aspis_quic::quinn_proto::{ConnectionStats, Dir, StreamId, TransportConfig};
use aspis_rpc::calls::limits::{FIRST_ANSWER, FIRST_REQUEST};
use aspis_rpc::peers::limits::{
    COMING, CONNECTIONS, DIALED, FROM_STRANGERS, HEAP, PAGE, PEERS, SECOND, WANTED,
};
use aspis_rpc::peers::{Ask, Stage, Unwanted};
use aspis_rt::heap::takes;
use calls::Engine;
use nodes::*;
use realm::node;

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::as_in(takes);

type Net = World<Real>;
const A: usize = 0;
const KIB: usize = 1024;

/// What a handshake can be made to keep besides, of CRYPTO data behind a
/// gap: as much as `crypto_buffer_size` allows, with quinn's 8 KiB of waste
/// and 64 pieces (`third_party/quinn-proto/PATCHES.md`). It is computed.
const AHEAD: usize = MAX_HANDSHAKE_OCTETS + (8 + 5) * KIB;

/// What is live, and what that takes in the process's allocator.
type Two = [usize; 2];

#[derive(Clone, Copy, Default)]
struct Count {
    before: Two,
    live: Two,
    peak: Two,
}

/// Counts what host `A`'s engine allocates.
fn meter(world: &mut Net) -> Arc<Mutex<Count>> {
    let (count, calls) = counter();
    world.calls = Some(calls);
    count
}

fn counter() -> (Arc<Mutex<Count>>, Calls) {
    let count = Arc::new(Mutex::new(Count::default()));
    let of = count.clone();
    let calls = Box::new(move |host, before| {
        if host != A {
            return;
        }
        let mut c = of.lock().unwrap();
        let now = [fuzz_alloc::live(), fuzz_alloc::held()];
        if before {
            c.before = now;
            fuzz_alloc::reset_peak();
        } else {
            let peak = [fuzz_alloc::peak(), fuzz_alloc::peak_held()];
            for i in 0..2 {
                c.peak[i] = c.peak[i].max(c.live[i] + peak[i] - c.before[i]);
                c.live[i] = c.live[i] + now[i] - c.before[i];
            }
        }
    });
    (count, calls)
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
    // It lets this node ask as much as it likes, and hears one message.
    transport.max_concurrent_bidi_streams(1000_u32.into());
    transport.max_concurrent_uni_streams(1_u32.into());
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

/// Writes as many of these octets as there is room for: the packets. quinn
/// paces what it sends, so `clock`, the peer's own, goes on by a few
/// microseconds.
fn write(
    world: &mut Net,
    raw: usize,
    clock: &mut u64,
    (id, length): (StreamId, usize),
) -> Vec<Vec<u8>> {
    let r = &mut world.raws[raw];
    let written = r.quic().send_stream(id).write(&vec![b'x'; length]);
    let length = written.unwrap();
    let mut sent = Vec::new();
    for _ in 0..1000 {
        *clock += 2000;
        sent.extend(r.transmit(*clock).into_iter().map(|(_, o)| o));
        if sent.iter().map(Vec::len).sum::<usize>() > length {
            break;
        }
    }
    assert!(!sent.is_empty(), "nothing was sent");
    sent
}

fn arrive(world: &mut Net, raw: usize, packets: &[Vec<u8>]) {
    let at = world.raws[raw].at;
    for octets in packets {
        world.with(A, |peers, turn| peers.receive(turn, at, octets));
    }
}

fn stats(world: &Net, raw: usize) -> ConnectionStats {
    let at = world.raws[raw].at;
    let view = world.links(A).into_iter().find(|l| l.remote == at);
    view.unwrap().stats
}

/// Every limit for what comes in, at once: windows that are full, nearly as
/// many gaps as a connection takes, and packets that one octet keeps.
/// Nothing of it can be read, since the first octet of each stream is
/// missing.
fn fill(world: &mut Net, raw: usize, mut streams: Vec<StreamId>) {
    // It never hears that anything has come, so it sends nothing again.
    world.tap = Some(Box::new(|_, _| false));
    for dir in [Dir::Bi, Dir::Uni] {
        let quic = world.raws[raw].quic();
        streams.extend(std::iter::from_fn(|| quic.streams().open(dir)));
    }
    assert!(streams.len() >= 14, "{}", streams.len());
    let (large, small) = streams.split_at(2);
    let mut clock = world.now;
    // The windows are 112 pieces, each as long as its packet, and 512 are
    // allowed. Of the others, every other octet is lost.
    let gap = |world: &mut Net, clock: &mut u64, i: usize| {
        let id = small[i % small.len()];
        write(world, raw, clock, (id, 1));
        write(world, raw, clock, (id, 1))
    };
    for i in 0..370 {
        let packets = gap(world, &mut clock, i);
        arrive(world, raw, &packets);
    }
    // One stream takes half of the window, and the next one all that is left.
    // The engine compacts what it has meanwhile, which takes the waste away,
    // so more gaps come after that. They are sent before, while there is
    // room.
    let mut late = Vec::new();
    for (n, id) in large.iter().enumerate() {
        if n == 1 {
            late.extend((370..396).map(|i| gap(world, &mut clock, i)));
        }
        write(world, raw, &mut clock, (*id, 1));
        let half = STREAM_WINDOW as usize - 1;
        let packets = write(world, raw, &mut clock, (*id, half));
        arrive(world, raw, &packets);
    }
    for packets in late {
        if stats(world, raw).reassembly.waste > 28 * KIB {
            break;
        }
        arrive(world, raw, &packets);
    }
    // This node acknowledges these, and nobody says that that came.
    ping(world, raw, 200);
    let stats = stats(world, raw);
    let kept = stats.reassembly;
    assert!(kept.chunks >= 470 && kept.waste > 24 * KIB, "{kept:?}");
    assert_eq!(stats.unacknowledged.others, 64);
    // It says no more.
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
    let before = count.lock().unwrap().live[0];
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
    let grown = (count.lock().unwrap().live[0] - before) / KIB;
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
    let before = count.lock().unwrap().live[0];
    for second in 0..45 {
        ping(&mut world, raw, 500);
        world.run_for(SECOND);
        let lost = &world.raws[raw].lost;
        assert_eq!(world.links(A).len(), 1, "after {second} s: {lost:?}");
    }
    let all = count.lock().unwrap().live[0];
    let grown = all.saturating_sub(before) / KIB;
    eprintln!(
        "a stranger that acknowledges nothing: {grown} KiB more, {} in all",
        all / KIB
    );
    // How much of that is the handshake's own, and so comes with each.
    world.run_for(60 * SECOND);
    assert!(world.links(A).is_empty());
    let own = all - count.lock().unwrap().live[0];
    eprintln!("the handshake had {} KiB of it", own / KIB);
    assert!(grown <= 40, "{grown} KiB");
    own
}

/// A stranger's first call at the realm's CA with either the longest answer,
/// which it takes slowly, or the longest request, which waits for a worker.
/// It has the place of one of the handshakes. Returns what the larger of the
/// two takes.
fn first_call_of_a_stranger() -> Two {
    let one = |seed, busy| {
        let mut world = Net::new(seed);
        let count = meter(&mut world);
        world.add(&NODE);
        let to = world.hosts[A].at;
        let mut e = Engine::new(&mut world);
        let before = count.lock().unwrap().live;
        let raw = world.add_raw(&BAD, hostile());
        world.raws[raw].heeds = false;
        world.raw(raw, |r, now| r.dial_first(now, to));
        assert!(e.run_until(&mut world, SECOND, |w| w.raws[raw].connected));
        e.first_call(&mut world, raw, busy);
        let stage = |w: &Net| w.links(A).first().map(|l| l.stage);
        assert_eq!(stage(&world), Some(Stage::First));
        // Another stream would end it, so nothing else is in its windows.
        world.tap = Some(Box::new(|_, _| false));
        ping(&mut world, raw, 200);
        assert_eq!(stage(&world), Some(Stage::First));
        let peak = count.lock().unwrap().peak;
        [0, 1].map(|i| peak[i] - before[i])
    };
    let [answers, waits] = [one(4, false), one(5, true)];
    eprintln!(
        "a stranger's first call: {} KiB with its answer, {} KiB while it waits",
        answers[0] / KIB,
        waits[0] / KIB
    );
    [0, 1].map(|i| answers[i].max(waits[i]))
}

/// This node's own first call, with the longest request and answer: what it
/// takes once its connection is there. That one has a place among those that
/// the node dials.
fn first_call_of_its_own() -> Two {
    use callers::nodes::{Real, World};
    let (count, calls) = counter();
    // Some of what the engine frees was made outside, by the tests' own part
    // of the node, so the count begins high enough to go down.
    count.lock().unwrap().live = [1 << 30; 2];
    let mut net = World::<Real>::new(6);
    net.calls = Some(calls);
    net.add(callers::who(0));
    net.add(callers::who(1));
    net.credentials(A, false);
    let mut town = callers::Town::of(net, 2);
    town.office(1);
    let to = town.place(1);
    town.wait_for_chain(A, 1, to).unwrap();
    let before = {
        let mut c = count.lock().unwrap();
        c.peak = c.live;
        c.live
    };
    let mut rng = callers::Random::new(1);
    let asks = FIRST_ANSWER;
    let body = callers::office::request_of(&mut rng, FIRST_REQUEST as usize, asks);
    let (failed, answer) = town.wait_for_answer(A, 1, &body).unwrap();
    assert!(!failed && answer.len() == FIRST_ANSWER as usize);
    let peak = count.lock().unwrap().peak;
    let took = [0, 1].map(|i| peak[i] - before[i]);
    eprintln!("its own first call: {} KiB more", took[0] / KIB);
    took
}

/// Says hello, and waits until the engine has it.
fn greet(world: &mut Net, e: &mut Engine, raw: usize) {
    world.raw(raw, |r, _| r.say(Dir::Uni, &hello(), true));
    let at = world.raws[raw].at;
    let confirmed = |w: &Net| {
        let of = w.links(A).into_iter().find(|l| l.remote == at);
        of.is_some_and(|l| l.stage.is_confirmed())
    };
    assert!(e.run_until(world, SECOND, confirmed), "{}", world.shown(A));
}

#[test]
fn every_limit_at_once() {
    nothing_acknowledged_by_a_peer();
    let silent = nothing_acknowledged_by_a_stranger();
    let (theirs, own) = (first_call_of_a_stranger(), first_call_of_its_own());
    let mut world = Net::new(1);
    let count = meter(&mut world);
    let shown = |name: &str| {
        let mut c = count.lock().unwrap();
        let [live, held] = c.live.map(|n| n / KIB);
        let [peak, most] = c.peak.map(|n| n / KIB);
        eprintln!("{name}: {live} KiB, at most {peak}; in the heap {held}, at most {most}");
        let was = *c;
        c.peak = c.live;
        was
    };
    world.add(&NODE);
    let to = world.hosts[A].at;
    let mut e = Engine::new(&mut world);

    // Two that this node dialed, before it had other peers. TLS is done, and
    // only the hello is missing.
    let mut dialed = Vec::new();
    for n in 12..12 + DIALED {
        let raw = known(&mut world, node(n));
        world.with(A, |peers, turn| {
            peers.want(node(n).id, turn.now + SECOND).unwrap();
            peers.run(turn);
        });
        let connected = e.run_until(&mut world, SECOND, |w| w.raws[raw].connected);
        assert!(connected, "{n}: {}", world.shown(A));
        dialed.push(raw);
    }

    // One connection of each peer, over which everything goes that calls
    // may have: sessions both ways, requests, answers and long bodies.
    let dial = |world: &mut Net, e: &mut Engine, n: usize| {
        let raw = known(world, node(n % PEERS));
        world.raws[raw].heeds = false;
        world.raw(raw, |r, now| r.dial(now, to));
        // A node begins one in two seconds.
        assert!(e.run_until(world, 4 * SECOND, |w| w.raws[raw].connected));
        e.run_for(world, SECOND / 10);
        raw
    };
    let mut raws: Vec<usize> = (0..PEERS).map(|n| dial(&mut world, &mut e, n)).collect();
    for raw in &raws {
        greet(&mut world, &mut e, *raw);
    }
    let idle = shown("connections that say nothing");
    // The first two have one more, and long answers there, so it stays.
    for n in PEERS..CONNECTIONS {
        let more = dial(&mut world, &mut e, n);
        greet(&mut world, &mut e, more);
        e.ask_for_long_answer(&mut world, more);
        raws.push(more);
    }
    let stages = |w: &Net, stage| w.links(A).iter().filter(|l| l.stage == stage).count();
    assert_eq!(stages(&world, Stage::Leaving), CONNECTIONS - PEERS);
    e.fill(&mut world, &raws[..PEERS]);
    let calls = shown("with calls");
    for raw in &raws {
        let begun = e.begin_requests(&mut world, *raw);
        fill(&mut world, *raw, begun);
    }
    let links = world.links(A).len();
    assert_eq!(links, CONNECTIONS + DIALED, "{}", world.shown(A));
    let full = shown("with full windows");

    // The two that this node dialed fill the windows too.
    for raw in dialed {
        fill(&mut world, raw, Vec::new());
    }
    assert_eq!(stages(&world, Stage::Handshake), DIALED);
    let dialed = shown("and with those of dialed ones");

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
        let mut others = 0;
        for n in 0..=WANTED {
            let authority = aspis_object_id::Uuid::v8_from_hash(&[n as u8; 16]);
            let node = aspis_object_id::well_known::node_object(authority).unwrap();
            match peers.want(node, turn.now + 100 * SECOND) {
                Ok(()) => others += 1,
                Err(why) => {
                    assert_eq!(why, Unwanted::Full);
                    break;
                }
            }
        }
        // The peers and the dialed ones are wanted already.
        assert!((WANTED - PEERS - DIALED..WANTED).contains(&others));
    });
    let start = world.hosts[A].questions.len();
    let asked = |w: &Net| {
        let asked = w.hosts[A].questions[start..].iter();
        asked.filter(|(_, q)| matches!(q.ask, Ask::Date)).count()
    };
    let come = e.run_until(&mut world, 3 * SECOND, |w| asked(w) == COMING);
    assert!(come, "{} of {COMING}: {}", asked(&world), world.shown(A));
    assert_eq!(world.links(A).len(), CONNECTIONS + DIALED + COMING);
    e.is_full();
    let all = shown("and with handshakes");

    eprintln!(
        "one connection's calls {} KiB, its windows {} KiB; one handshake {} KiB",
        (calls.live[0] - idle.live[0]) / CONNECTIONS / KIB,
        (full.live[0] - calls.live[0]) / CONNECTIONS / KIB,
        (all.live[0] - dialed.live[0]) / COMING / KIB,
    );
    // A handshake costs more while nothing of it is acknowledged, and it may
    // have data behind a gap. A few blocks have all of that, so it takes no
    // more in the heap.
    let sums = [0, 1].map(|i| {
        let handshake = (all.live[i] - dialed.live[i]) / COMING;
        let one = AHEAD + silent.saturating_sub(handshake);
        // One of the handshakes may be a stranger's first call by now, and
        // the node may make one of its own.
        // While its request comes, its one stream can fill the windows, as a
        // peer's streams do.
        let windows = (full.live[i] - calls.live[i]) / CONNECTIONS;
        let coming = idle.live[i] / PEERS + windows + FIRST_REQUEST as usize;
        let first = theirs[i].max(coming).saturating_sub(handshake + one);
        all.peak[i] + COMING * one + first + own[i]
    });
    let [asked, taken] = sums.map(|n| n / KIB);
    eprintln!("with what isn't here: {asked} KiB, which take {taken} KiB of the heap");
    let sum = sums[1];
    eprintln!("so {} KiB of heap", sum.div_ceil(3) * 4 / KIB);
    // A quarter of the heap stays free. A heap of 1 MiB less wouldn't do.
    assert!(sum <= HEAP / 4 * 3, "{} KiB is too little", HEAP / KIB);
    let less = HEAP - KIB * KIB;
    assert!(sum > less / 4 * 3, "{} KiB is enough", less / KIB);
    assert_eq!(HEAP % PAGE, 0);
}
