// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's badges: no two writers of the log share a bucket of
//! the kernel's rate limit, the kinds of message never meet, and every
//! decoder gives back what the encoder took and nothing else.

use std::collections::HashSet;

use aspis_boot::ENTRIES;
use aspis_boot::badge::{LOG_BUCKETS, Message, Run, Writer, grant_number};
use aspis_boot::env::MAX_RUN;
use aspis_boot::manifest::consts::MAX_GRANTS;

/// Every run of every entry.
fn runs() -> impl Iterator<Item = Run> {
    (0..ENTRIES).flat_map(|entry| (1..=MAX_RUN).map(move |run| Run { entry, run }))
}

/// The runs there can't be.
const NO_RUNS: [Run; 4] = [
    Run { entry: 0, run: 0 },
    Run {
        entry: 0,
        run: MAX_RUN + 1,
    },
    Run {
        entry: ENTRIES,
        run: 1,
    },
    Run {
        entry: usize::MAX,
        run: u16::MAX,
    },
];

#[test]
fn the_kernels_messages_are_as_the_layout_says() {
    let run = Run { entry: 5, run: 3 };
    assert_eq!(Message::Fault(run).badge(), Some(0x305));
    assert_eq!(Message::Memory(run).badge(), Some(0x100_0000_0305));
    let last = Run {
        entry: ENTRIES - 1,
        run: MAX_RUN,
    };
    assert_eq!(Message::Fault(last).badge(), Some(0xf_ff1f));
}

#[test]
fn every_message_round_trips_and_no_two_meet() {
    let mut all = HashSet::new();
    for run in runs() {
        for message in [Message::Fault(run), Message::Memory(run)] {
            let badge = message.badge().expect("a badge");
            assert_ne!(badge, 0, "0 is no badge");
            assert_eq!(Message::of(badge), Some(message));
            assert!(all.insert(badge), "{message:?} has another's badge");
        }
    }
    assert_eq!(all.len(), 2 * ENTRIES * usize::from(MAX_RUN));
}

#[test]
fn a_badge_that_no_message_has_is_refused() {
    for run in NO_RUNS {
        assert_eq!(Message::Fault(run).badge(), None);
        assert_eq!(Message::Memory(run).badge(), None);
        assert_eq!(Writer::Entry(run).badge(), None);
    }
    let good = Message::Fault(Run { entry: 5, run: 3 }).badge().unwrap();
    // Every bit above the run, but the one that tells the kinds apart.
    for bit in 20..64 {
        let of = Message::of(good | 1 << bit);
        assert_eq!(of.is_some(), bit == 40, "bit {bit}");
    }
    // An entry past the last, and run 0.
    assert_eq!(Message::of(0x300 | ENTRIES as u64), None);
    assert_eq!(Message::of(0x05), None);
    assert_eq!(Message::of(1 << 40 | 0x05), None);
}

/// The kernel gives the root server's own badge more room in the log.
#[test]
fn the_kernel_knows_the_root_servers_badge() {
    let root = Writer::RootServer.badge();
    assert_eq!(root, Some(klog::limit::ROOT_SERVER));
    assert_eq!(LOG_BUCKETS, klog::limit::BUCKETS as u64);
}

#[test]
fn no_two_writers_share_a_bucket() {
    let mut buckets = HashSet::new();
    for writer in [Writer::RootServer, Writer::Monitor, Writer::LastBoot] {
        let badge = writer.badge().expect("a badge");
        assert_eq!(Writer::of(badge), Some(writer));
        assert!(buckets.insert(badge % LOG_BUCKETS));
    }
    for entry in 0..ENTRIES {
        let bucket = |run| {
            let writer = Writer::Entry(Run { entry, run });
            writer.badge().expect("a badge") % LOG_BUCKETS
        };
        assert!(buckets.insert(bucket(1)), "entry {entry} shares a bucket");
        // A new run doesn't give a noisy entry a new allowance.
        assert!((1..=MAX_RUN).all(|run| bucket(run) == bucket(1)));
    }
    // Nor does one of the process manager give its programs one.
    let programs = |run| Writer::Programs(run).badge().expect("a badge") % LOG_BUCKETS;
    assert!(buckets.insert(programs(1)), "the programs share a bucket");
    assert!((1..=MAX_RUN).all(|run| programs(run) == programs(1)));
    assert_eq!(buckets.len(), ENTRIES + 4);
}

#[test]
fn every_writer_round_trips() {
    let mut all = HashSet::new();
    for run in runs() {
        let writer = Writer::Entry(run);
        let badge = writer.badge().expect("a badge");
        assert_eq!(Writer::of(badge), Some(writer));
        assert!(all.insert(badge));
        // What the kernel takes for a copy of the log ring's capability.
        assert!(badge < 1 << 44);
    }
    assert_eq!(Writer::Entry(Run { entry: 0, run: 1 }).badge(), Some(0x84));
    for run in 1..=MAX_RUN {
        let writer = Writer::Programs(run);
        let badge = writer.badge().expect("a badge");
        assert_eq!(Writer::of(badge), Some(writer));
        assert!(all.insert(badge) && badge < 1 << 44);
    }
    // The writer is 36.
    assert_eq!(Writer::Programs(3).badge(), Some(0x1a4));
}

#[test]
fn a_badge_that_no_writer_has_is_refused() {
    // None, an entry and the programs with run 0, the three that have no runs
    // with one, a writer past the last, and a run past the last.
    let past = LOG_BUCKETS + ENTRIES as u64 + 5;
    for badge in [
        0,
        4,
        36,
        0x81,
        0x82,
        0x83,
        past,
        0xff,
        4096 << 7 | 4,
        4096 << 7 | 36,
        u64::MAX,
    ] {
        assert_eq!(Writer::of(badge), None, "{badge:#x}");
    }
    for run in [0, MAX_RUN + 1, u16::MAX] {
        assert_eq!(Writer::Programs(run).badge(), None);
    }
}

#[test]
fn every_grant_has_its_own_number() {
    let mut all = HashSet::new();
    for client in 0..ENTRIES {
        for grant in 0..MAX_GRANTS as usize {
            let number = grant_number(client, grant).expect("a number");
            assert_ne!(number, 0);
            assert!(all.insert(number));
        }
    }
    assert_eq!(grant_number(0, 0), Some(1));
    assert_eq!(grant_number(2, 3), Some(0x204));
    assert_eq!(grant_number(ENTRIES, 0), None);
    assert_eq!(grant_number(0, MAX_GRANTS as usize), None);
}
