// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap one connection takes when its windows are full, in the
//! smallest pieces that a peer can send (C29). The network server's heap is
//! set from these numbers, so a change that raises them fails here first.
//!
//! It is its own test binary, whose tests take turns, so no other test's
//! allocations are counted. TLS's keys aren't: `fuzz/quinn-oracle`'s `heap` measures
//! those.

use std::sync::{Mutex, MutexGuard};

use aspis_quic::config::{self, CONNECTION_WINDOW, STREAM_WINDOW, STREAMS_BOTH_WAYS};
use fuzz_gate::quic_targets::{Space, World, setting, step, stream_frame, varint};

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::unlimited();

const KIB: usize = 1024;
const WINDOW: usize = CONNECTION_WINDOW as usize;
/// A stream takes half of it, so two fill it.
const HALF: usize = STREAM_WINDOW as usize;

fn world() -> World {
    World::new(setting::CONNECTED, &[], config::transport())
}

/// Sends pieces of a stream, as many in a packet as fit.
fn send(world: &mut World, pieces: impl Iterator<Item = (u64, usize, usize)>) {
    let mut frames = Vec::new();
    for (id, offset, length) in pieces {
        frames.extend(stream_frame(
            id,
            offset as u64,
            &[b'x'; 1200][..length],
            false,
        ));
        if frames.len() > 1100 {
            world.frames(Space::Data, &std::mem::take(&mut frames));
        }
    }
    world.frames(Space::Data, &frames);
}

/// Fills the send window, in streams of both ends, while every other packet
/// is lost.
fn fill_the_send_window(world: &mut World) {
    world.step(step::OPEN, &[0]);
    for _ in 0..50 {
        for which in 0..9 {
            world.step(step::WRITE, &[&[which][..], &[7; 1000]].concat());
        }
        // ACK: of the last packets each other one. quinn leaves numbers out,
        // and ends the connection if one of those is acknowledged.
        let mut numbers: Vec<u32> = world.sent.iter().step_by(2).copied().collect();
        numbers.dedup_by(|next, before| *before < *next + 2);
        let mut ack = [&[2][..], &varint(numbers[0].into())].concat();
        ack.extend([0, numbers.len() as u8 - 1, 0]);
        for pair in numbers.windows(2) {
            let gap = pair[0] - pair[1] - 2;
            ack.extend([&varint(gap.into())[..], &[0]].concat());
        }
        world.frames(Space::Data, &ack);
    }
    // And then nothing is acknowledged.
    for _ in 0..3 {
        for which in 0..9 {
            world.step(step::WRITE, &[&[which][..], &[7; 60_000]].concat());
        }
    }
}

/// The streams that a peer may open at once, of both kinds.
const STREAMS: u64 = 40;

fn stream(i: u64) -> u64 {
    let both_ways = u64::from(STREAMS_BOTH_WAYS);
    match i % STREAMS {
        i if i < both_ways => 4 * i,
        i => 4 * (i - both_ways) + 2,
    }
}

/// One octet, and then a gap, in each of `streams` streams in turn.
fn gaps(streams: u64, count: u64) -> impl Iterator<Item = (u64, usize, usize)> {
    (0..count).map(move |i| (stream(i % streams), (i / streams * 2 + 1) as usize, 1))
}

/// Both windows full, in pieces of this length.
fn full(length: usize) -> impl DoubleEndedIterator<Item = (u64, usize, usize)> {
    (0..WINDOW / length).map(move |i| {
        let at = i * length;
        (stream((at / HALF) as u64), at % HALF, length)
    })
}

/// Each piece in a packet of its own, which is as long as a packet gets.
fn send_alone(world: &mut World, pieces: impl Iterator<Item = (u64, usize, usize)>) {
    for (id, offset, length) in pieces {
        let mut frames = stream_frame(id, offset as u64, &[b'x'; 1200][..length], false);
        frames.resize(1150, 0);
        world.frames(Space::Data, &frames);
    }
}

/// Every limit for what comes in, at once: windows that are full of long
/// pieces, as many gaps as a connection takes, and packets that a few octets
/// keep.
fn fill_the_receive_window(world: &mut World) {
    // 60 octets for the gaps in each of 38 streams.
    let rest = WINDOW - 38 * 60;
    send(
        world,
        (0..rest / 1024).map(|i| (stream((i / 63) as u64), i % 63 * 1024, 1024)),
    );
    let few = |i: usize| (stream(2 + i as u64 % 38), i / 38 * 2 + 1, 1);
    // They are compacted at the 1,025th, and then as many come again. In
    // packets of their own, they are compacted for what they waste.
    send_alone(world, (0..480).map(few));
    send(world, (480..500).chain(0..480).map(few));
}

/// Every stream has 1,000 pieces for a moment, each of them twice, and then
/// the application reads it to its end or to the last octet that came.
fn fill_and_read(world: &mut World, fin: bool) {
    for i in 0..STREAMS {
        send(world, (0..1000).map(|n| (stream(i), n / 2 * 2 + 1, 1)));
        let rest = [b'x'; 600];
        world.frames(Space::Data, &stream_frame(stream(i), 0, &rest, false));
        world.frames(Space::Data, &stream_frame(stream(i), 600, &rest, fin));
        let place = world.place(stream(i));
        let place = place.unwrap_or_else(|| panic!("stream {i}: {:?}", world.kinds));
        world.step(step::READ, &[place, 0]);
    }
}

static TURN: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

/// `stays` and `most` are what was measured in December 2026, and about a
/// tenth.
fn measure(name: &str, stays: usize, most: usize, fill: &dyn Fn(&mut World)) {
    let before = fuzz_alloc::live();
    fuzz_alloc::reset_peak();
    let mut world = world();
    fill(&mut world);
    assert!(world.is_open(), "{name}: {:?}", world.kinds);
    let live = fuzz_alloc::live() - before;
    let peak = fuzz_alloc::peak() - before;
    let kept = world.stats().reassembly;
    eprintln!(
        "{name}: {} KiB, at most {} KiB; {} pieces, {} wasted, {} copied in {} times",
        live / KIB,
        peak / KIB,
        kept.chunks,
        kept.waste,
        kept.copied,
        kept.compactions
    );
    assert!(live <= stays * KIB, "{name}: over {stays} KiB stay");
    assert!(peak <= most * KIB, "{name}: over {most} KiB");
    world.end();
}

#[test]
fn a_connection_with_full_windows() {
    let _turn = turn();
    // Whatever is made once for each process.
    drop(world());
    measure("idle", 10, 16, &|_| {});
    measure("whole pieces", 170, 180, &|world| send(world, full(1024)));
    measure("single octets", 270, 425, &|world| send(world, full(1)));
    measure("single octets, the last first", 265, 510, &|world| {
        send(world, full(1).rev())
    });
    // A connection takes 512 gaps, and looks when there are over 1,024
    // pieces. In packets of their own, they waste more than it allows after
    // the first 29.
    for streams in [1, 8, STREAMS] {
        let name = format!("gaps in {streams} streams");
        measure(&name, 106, 110, &|world| send(world, gaps(streams, 1000)));
        let name = format!("{name}, one in each packet");
        measure(&name, 138, 161, &|world| {
            send_alone(world, gaps(streams, 500))
        });
    }
    measure("full windows with 500 gaps", 200, 207, &|world| {
        send(
            world,
            (0..500).map(|i| (stream(i / 250), (i % 250) as usize * 262, 261)),
        );
    });
    measure("all that may come", 300, 305, &fill_the_receive_window);
    measure("streams with one octet", 26, 27, &|world| {
        send(world, (0..STREAMS).map(|i| (stream(i), 0, 1)));
    });
    measure("streams that were read to their end", 59, 151, &|world| {
        fill_and_read(world, true)
    });
    measure("streams that were read and are open", 59, 151, &|world| {
        fill_and_read(world, false)
    });
    measure("sending", 150, 214, &fill_the_send_window);
    measure("all that may come, and sending", 396, 461, &|world| {
        fill_the_receive_window(world);
        fill_the_send_window(world);
    });
    // What `peers_heap` counts for what is sent is this less "all that may
    // come".
    measure("and nothing is acknowledged", 440, 505, &|world| {
        fill_the_receive_window(world);
        (0..200).for_each(|_| world.frames(Space::Data, &[1, 0, 0, 0]));
        // Small packets first, until no more may go. The rest waits.
        send_small(world, 200);
        let own = world.newest();
        for _ in 0..3 {
            for which in 0..=own {
                world.step(step::WRITE, &[&[which][..], &[7; 60_000]].concat());
            }
        }
        let kept = world.stats().unacknowledged;
        assert_eq!((kept.ack_eliciting, kept.others), (128, 64));
    });
}

/// A peer that acknowledges nothing and has this node acknowledge PINGs. Now
/// and then this node has to send something else, which upstream's limit on
/// what it remembers began again at. A thousand of its records took 192 KiB.
#[test]
fn what_is_never_acknowledged_is_bounded() {
    let _turn = turn();
    let ping = [1, 0, 0, 0];
    measure("PINGs alone", 20, 22, &|world| {
        (0..20_000).for_each(|_| world.frames(Space::Data, &ping));
    });
    // Each stream is reset and stopped, as `aspis_rpc::peers` does.
    let turned_away = |world: &mut World, pings: usize| {
        for i in 0..STREAMS {
            let id = stream(i);
            world.frames(Space::Data, &stream_frame(id, 0, b"x", false));
            let place = world.place(id).expect("a stream");
            world.step(step::STOP, &[place]);
            world.step(step::RESET, &[place]);
            (0..pings).for_each(|_| world.frames(Space::Data, &ping));
        }
        let kept = world.stats().unacknowledged;
        assert_eq!(kept.others, 64, "{kept:?}");
    };
    measure("PINGs between streams", 69, 71, &|world| {
        turned_away(world, 1000)
    });
    // And the most that waits for an acknowledgment. Then the node sends
    // nothing new but probes.
    measure("small packets", 99, 101, &|world| {
        turned_away(world, 200);
        send_small(world, 400);
        assert_eq!(world.stats().unacknowledged.ack_eliciting, 128);
        world.step(step::WAIT, &[0, 60, 0]);
        let kept = world.stats().unacknowledged.ack_eliciting;
        assert!((130..150).contains(&kept), "{kept}");
    });
}

/// This node writes single octets, each of which goes in a packet of its own.
/// It gives the packets' numbers.
fn send_small(world: &mut World, count: usize) -> Vec<u32> {
    world.step(step::OPEN, &[0]);
    let own = world.newest();
    let mut numbers = Vec::new();
    for _ in 0..count {
        world.step(step::WRITE, &[own, b'x']);
        numbers.push(world.sent[0]);
    }
    numbers.dedup();
    numbers
}

/// Probes go out however much is unacknowledged. A peer that acknowledges the
/// oldest packet each time doesn't get many: that packet's age is then the
/// round trip.
#[test]
fn a_peer_that_acknowledges_the_oldest_alone_gets_few_probes() {
    let _turn = turn();
    for wait in [1_u16, 40, 512, 5000] {
        let mut world = world();
        let numbers = send_small(&mut world, 400);
        assert_eq!(world.stats().unacknowledged.ack_eliciting, 128);
        let mut most = 0;
        for number in numbers {
            let ack = [&[2][..], &varint(number.into()), &[0, 0, 0]].concat();
            world.frames(Space::Data, &ack);
            world.step(step::WAIT, &wait.to_be_bytes());
            most = most.max(world.stats().unacknowledged.ack_eliciting);
        }
        eprintln!("at most {most} packets with a wait of {wait} ms");
        assert!(most < 128 + 24, "{most}");
        assert!(world.is_open(), "{:?}", world.kinds);
        world.end();
    }
}

/// One gap more than a connection takes ends it, in however many streams
/// they are. A peer that means well makes about 55 (`crates/quic`'s tests).
#[test]
fn too_many_gaps_end_the_connection() {
    let _turn = turn();
    for streams in [1, 8, STREAMS] {
        let mut taken = world();
        send_alone(&mut taken, gaps(streams, 512));
        assert!(taken.is_open(), "{streams} streams: {:?}", taken.kinds);
        // It looks when it has to compact, so not at the first one more.
        send_alone(&mut taken, gaps(streams, 560).skip(512));
        assert!(taken.kinds.contains(&"too-many-gaps"), "{streams} streams");
        taken.end();

        let mut many = world();
        send(&mut many, gaps(streams, 1200));
        assert!(many.kinds.contains(&"too-many-gaps"), "{streams} streams");
        many.end();
    }
}

/// What compacting costs: the octets that it copies for each octet that
/// comes. [`World`] holds every input to a limit, which the fuzzer looks for
/// a way over; these are the worst that are known.
#[test]
fn compacting_is_rare() {
    let _turn = turn();
    let measure = |name, most: u64, fill: &dyn Fn(&mut World)| {
        let mut world = world();
        fill(&mut world);
        assert!(world.is_open(), "{name}: {:?}", world.kinds);
        let stats = world.stats();
        let (came, kept) = (stats.udp_rx.bytes, stats.reassembly);
        let packets = stats.udp_rx.datagrams;
        eprintln!(
            "{name}: {came} octets came in {packets} packets, {} copied in {} times",
            kept.copied, kept.compactions
        );
        assert!(kept.copied <= most * came, "{name}: {}", kept.copied);
        assert!(4 * kept.compactions <= packets, "{name}: at every packet");
        world.end();
    };
    measure("whole pieces", 1, &|world| send(world, full(1024)));
    measure("single octets", 4, &|world| send(world, full(1)));
    measure("one octet in each packet", 1, &|world| {
        send_alone(world, (0..4000).map(|i| (0, i, 1)))
    });
    measure("gaps, one in each packet", 1, &|world| {
        send_alone(world, gaps(STREAMS, 500))
    });
    // 480 pieces of up to 190 octets, each of which grows by one octet at a
    // time, so that all of them are copied each time.
    measure("many that grow", 16, &|world| {
        let grow = |n: usize| (0..480).map(move |i| (stream(i), i as usize / 40 * 200 + n + 1, 1));
        send(world, (0..190).flat_map(grow));
    });
}
