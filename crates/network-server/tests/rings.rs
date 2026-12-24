// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The rings between two threads.

use core::net::Ipv6Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use aspis_network_server::rings::{Counts, Not, OCTETS, PLACES, Remote, Ring};

/// The octets, and where they are from, of the datagram with this number.
fn made(n: u32) -> (Remote, Vec<u8>) {
    let mixed = u64::from(n).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let len = (mixed >> 40) as usize % (OCTETS + 1);
    let remote = Remote {
        address: Ipv6Addr::from_bits(u128::from(mixed) << 61 | u128::from(n)),
        port: (mixed >> 16) as u16,
        unproved: mixed & 1 == 0,
    };
    let octets = (0..len).map(|i| (mixed >> (i % 57)) as u8 ^ i as u8);
    (remote, octets.collect())
}

#[test]
fn an_empty_ring_gives_nothing() {
    let ring = Ring::new();
    let (mut writer, mut reader) = ring.split().unwrap();
    assert!(ring.split().is_none(), "one end for one thread");
    let mut out = [7; OCTETS];
    assert!(reader.is_empty() && reader.take(&mut out).is_none());
    assert_eq!((writer.room(), out), (PLACES, [7; OCTETS]));
    // Each time that it gets empty again.
    for n in 0..3 * PLACES as u32 {
        let (remote, octets) = made(n);
        writer.put(&remote, &octets).unwrap();
        assert!(!reader.is_empty());
        let (from, len) = reader.take(&mut out).unwrap();
        assert_eq!((from, &out[..len]), (remote, &octets[..]));
        assert!(reader.is_empty() && reader.take(&mut out).is_none());
    }
    assert_eq!(
        ring.counts(),
        Counts {
            dropped: 0,
            most: 1
        }
    );
}

#[test]
fn a_full_ring_takes_no_more() {
    let ring = Ring::new();
    let (mut writer, mut reader) = ring.split().unwrap();
    let mut out = [0; OCTETS];
    // From another place each time.
    for turn in 0..PLACES as u32 + 3 {
        for n in 0..PLACES as u32 {
            assert_eq!(writer.room(), PLACES - n as usize);
            let (remote, octets) = made(turn * 1_000 + n);
            writer.put(&remote, &octets).unwrap();
        }
        assert_eq!(writer.room(), 0);
        let (remote, octets) = made(1);
        assert_eq!(writer.put(&remote, &octets), Err(Not::Room));
        assert!(!writer.put_or_drop(&remote, &octets));
        assert_eq!(ring.counts().dropped, turn + 1);
        // Nothing in it has changed, and one place makes room for one.
        let (from, len) = reader.take(&mut out).unwrap();
        assert_eq!((from, out[..len].to_vec()), made(turn * 1_000));
        assert_eq!(writer.room(), 1);
        writer.put(&remote, &octets).unwrap();
        assert_eq!(writer.put(&remote, &octets), Err(Not::Room));
        for n in 1..PLACES as u32 {
            let (from, len) = reader.take(&mut out).unwrap();
            assert_eq!((from, out[..len].to_vec()), made(turn * 1_000 + n));
        }
        let (from, len) = reader.take(&mut out).unwrap();
        assert_eq!((from, out[..len].to_vec()), made(1));
        assert!(reader.is_empty());
    }
    assert_eq!(ring.counts().most, PLACES as u32);
}

#[test]
fn lengths() {
    let ring = Ring::new();
    let (mut writer, mut reader) = ring.split().unwrap();
    let remote = made(5).0;
    let long = vec![1; OCTETS + 1];
    assert_eq!(writer.put(&remote, &long), Err(Not::Fits));
    assert!(!writer.put_or_drop(&remote, &long));
    assert_eq!(
        ring.counts(),
        Counts {
            dropped: 1,
            most: 0
        }
    );
    let mut out = [0; OCTETS];
    for n in 0..=OCTETS {
        // What was in the place before doesn't come with it.
        out.fill(0x55);
        writer.put(&remote, &long[..n]).unwrap();
        assert_eq!(reader.take(&mut out), Some((remote, n)));
        assert!(out[..n].iter().all(|o| *o == 1));
        assert!(out[n..].iter().all(|o| *o == 0x55));
    }
}

/// Two real threads, one at each end: everything comes once, whole and in
/// order.
#[test]
fn two_threads() {
    const ALL: u32 = 60_000;
    static RING: Ring = Ring::new();
    static TAKEN: AtomicU32 = AtomicU32::new(0);
    let (mut writer, mut reader) = RING.split().unwrap();
    let end = Instant::now() + Duration::from_secs(100);
    let other = std::thread::spawn(move || {
        let mut out = [0; OCTETS];
        for n in 0..ALL {
            let (from, len) = loop {
                match reader.take(&mut out) {
                    Some(d) => break d,
                    None => std::thread::yield_now(),
                }
                assert!(Instant::now() < end, "{n} never comes");
            };
            assert_eq!((from, out[..len].to_vec()), made(n));
            TAKEN.store(n + 1, Ordering::Relaxed);
            if n % 5_000 == 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(reader.is_empty());
    });
    let mut full = 0_u64;
    for n in 0..ALL {
        let (remote, octets) = made(n);
        while writer.put(&remote, &octets).is_err() {
            full += 1;
            assert!(Instant::now() < end && !other.is_finished());
            std::thread::yield_now();
        }
    }
    other.join().unwrap();
    assert_eq!(TAKEN.load(Ordering::Relaxed), ALL);
    assert!(full > 0, "the ring was never full");
    assert_eq!(RING.counts().most, PLACES as u32);
}
