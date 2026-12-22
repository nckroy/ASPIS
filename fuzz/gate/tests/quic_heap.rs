// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap one connection takes when its windows are full, in the
//! smallest pieces that a peer can send (C29). The network server's heap is
//! set from these numbers, so a change that raises them fails here first.
//!
//! It is its own test binary, with one test, so no other test's allocations
//! are counted. TLS's keys aren't: `fuzz/quinn-oracle`'s `heap` measures
//! those.

use fuzz_gate::quic_targets::{Space, World, setting, step, stream_frame, transport, varint};
use quinn_proto::VarInt;

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::unlimited();

const KIB: usize = 1024;
/// Both windows. They and the number of streams are the plan's, for the
/// network server.
const WINDOW: usize = 128 * KIB;

fn world() -> World {
    let mut transport = transport();
    let window = VarInt::from_u32(WINDOW as u32);
    transport
        .receive_window(window)
        .stream_receive_window(window)
        .send_window(WINDOW as u64)
        .max_concurrent_bidi_streams(VarInt::from_u32(32))
        .max_concurrent_uni_streams(VarInt::from_u32(8));
    World::new(setting::CONNECTED, &[], transport)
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

/// One octet, and then a gap, in each of 8 streams in turn.
fn gap_in_8(i: usize) -> (u64, usize, usize) {
    (4 * (i as u64 % 8), i / 8 * 2 + 1, 1)
}

#[test]
fn a_connection_with_full_windows() {
    // Whatever is made once for each process.
    drop(world());
    // Each `most` is what was measured in December 2026, and about a tenth.
    let measure = |name, most: usize, fill: &dyn Fn(&mut World)| {
        let before = fuzz_alloc::live();
        fuzz_alloc::reset_peak();
        let mut world = world();
        fill(&mut world);
        assert!(world.is_open(), "{name}: {:?}", world.kinds);
        let live = fuzz_alloc::live() - before;
        let peak = fuzz_alloc::peak() - before;
        eprintln!("{name}: {} KiB, at most {} KiB", live / KIB, peak / KIB);
        assert!(peak <= most * KIB, "{name}: over {most} KiB");
        world.end();
    };

    measure("idle", 20, &|_| {});
    measure("whole pieces", 180, &|world| {
        send(world, (0..WINDOW / 1024).map(|i| (0, i * 1024, 1024)));
    });
    measure("single octets", 475, &|world| {
        send(world, (0..WINDOW).map(|i| (0, i, 1)));
    });
    measure("single octets, the last first", 475, &|world| {
        send(world, (0..WINDOW).rev().map(|i| (0, i, 1)));
    });
    // quinn ends a connection with over 1,024 gaps in a stream. These are
    // near the most that it takes, in few packets and in one packet each.
    measure("gaps in one stream", 190, &|world| {
        send(world, (0..1000).map(|i| (0, 2 * i + 1, 1)));
    });
    measure("gaps in 8 streams", 1025, &|world| {
        send(world, (0..8 * 1000).map(gap_in_8));
    });
    measure("gaps, one in each packet", 330, &|world| {
        for i in 0..1000 {
            let mut frames = stream_frame(0, 2 * i + 1, b"x", false);
            frames.resize(1150, 0);
            world.frames(Space::Data, &frames);
        }
    });
    measure("gaps in 8 streams, one in each packet", 1510, &|world| {
        for (id, offset, _) in (0..8 * 1000).map(gap_in_8) {
            let mut frames = stream_frame(id, offset as u64, b"x", false);
            frames.resize(1150, 0);
            world.frames(Space::Data, &frames);
        }
    });
    // All that a peer may do at once: the streams of both kinds.
    let everywhere = |i: usize| {
        let stream = i as u64 % 40;
        let id = if stream < 32 {
            4 * stream
        } else {
            4 * (stream - 32) + 2
        };
        (id, i / 40 * 2 + 1, 1)
    };
    measure("gaps in all 40 streams", 4900, &|world| {
        send(world, (0..40 * 1000).map(everywhere));
    });
    measure(
        "gaps in all 40 streams, one in each packet",
        6400,
        &|world| {
            for (id, offset, _) in (0..40 * 1000).map(everywhere) {
                let mut frames = stream_frame(id, offset as u64, b"x", false);
                frames.resize(1150, 0);
                world.frames(Space::Data, &frames);
            }
        },
    );
    measure("full windows with 1,000 gaps", 330, &|world| {
        send(world, (0..1000).map(|i| (0, i * 131, 130)));
    });
    measure("sending", 220, &fill_the_send_window);
    measure("gaps in 8 streams, and sending", 1250, &|world| {
        send(world, (0..8 * 1000).map(gap_in_8));
        fill_the_send_window(world);
    });
}
