// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Four threads that write one ring at once, on this machine's processor,
//! and a reader beside them. Whether a missing fence shows here depends on
//! the machine: `model.rs` is the test for that.

use std::{
    sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
    thread,
    time::{Duration, Instant},
};

use aspis_log::ring::{RECORD, SLOT_WORDS, SLOTS};
use aspis_log::{Level, Reader, Ring, Written, record};

const THREADS: u64 = 4;
const LINES: u64 = 10_000;
/// The whole test's limit. It takes well under a second here.
const LIMIT: Duration = Duration::from_secs(20);

/// The text of a thread's line: its length and each of its characters come
/// from the two numbers, so a record that is half one line and half another
/// shows.
fn text(thread: u64, i: u64) -> String {
    let length = (i * 7 + thread * 97) % 385;
    let from = i * 31 + thread;
    (0..length)
        .map(|k| char::from(b'!' + ((from + k * (from % 5 + 1)) % 94) as u8))
        .collect()
}

fn record(to: &mut [u8; RECORD], thread: u64, i: u64) -> usize {
    let text = text(thread, i);
    let written = Written {
        at: i,
        level: Level::INFO,
        run: thread as u16,
        text: text.as_str().into(),
        event: Some((i * THREADS + thread) as u32),
        date: None,
        call: None,
        unknown_: Default::default(),
    };
    record::encode(&written, to).unwrap()
}

fn four_threads(slots: usize) {
    let began = Instant::now();
    let late = || assert!(began.elapsed() < LIMIT, "too slow");
    let memory: Vec<AtomicU64> = (0..slots * SLOT_WORDS).map(|_| AtomicU64::new(0)).collect();
    let ring = Ring::new(&memory[..]);
    assert!(ring.start());
    let done = AtomicBool::new(false);
    let (written, reader, seen) = thread::scope(|s| {
        let writers: Vec<_> = (0..THREADS)
            .map(|t| {
                let ring = &ring;
                s.spawn(move || {
                    let mut octets = [0; RECORD];
                    let mut written = 0;
                    for i in 0..LINES {
                        let n = record(&mut octets, t, i);
                        written += u64::from(ring.push(&octets[..n]).is_some());
                        if i % 1_000 == 0 {
                            late();
                        }
                    }
                    written
                })
            })
            .collect();
        let read = s.spawn(|| {
            let mut reader = Reader::default();
            let mut seen = [None; THREADS as usize];
            let mut last_rounds = 0;
            // Three rounds after the writers' last line: one may be waiting
            // for a gap.
            while last_rounds < 3 {
                late();
                last_rounds += u32::from(done.load(SeqCst));
                reader.round(&memory[..], slots, |r| {
                    let (t, i) = (u64::from(r.written.run), r.written.at);
                    assert_eq!(&*r.written.text, text(t, i), "record {} is a mix", r.number);
                    assert_eq!(r.written.event, Some((i * THREADS + t) as u32));
                    // A thread's lines come in the order in which it wrote.
                    let seen = &mut seen[t as usize];
                    assert!(*seen < Some(i));
                    *seen = Some(i);
                });
            }
            (reader, seen)
        });
        let written: u64 = writers.into_iter().map(|w| w.join().unwrap()).sum();
        done.store(true, SeqCst);
        let (reader, seen) = read.join().unwrap();
        (written, reader, seen)
    });
    late();
    let counts = reader.counts();
    assert_eq!((counts.damaged, counts.anew), (0, 0));
    assert_eq!(written + u64::from(ring.dropped()), THREADS * LINES);
    assert!(counts.read > 0 && counts.read <= written);
    assert!(counts.read + counts.missed <= THREADS * LINES);
    eprintln!(
        "{slots} slots: {counts:?}, {} dropped, {seen:?}, {} ms",
        ring.dropped(),
        began.elapsed().as_millis()
    );
}

#[test]
fn four_threads_write_whole_lines() {
    four_threads(SLOTS);
}

/// So few slots that threads meet in one all the time.
#[test]
fn four_threads_meet_in_two_slots() {
    four_threads(2);
}
