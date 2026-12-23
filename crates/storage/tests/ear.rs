// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ear, between two threads: the newest request wins, none is half read,
//! and one that comes just before the server begins to wait still wakes it.
//! `tests/wire.rs` has the messages.

use std::{
    sync::{
        Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use aspis_pager::{
    clock::{Phase, Wanted},
    registry::Key,
};
use aspis_storage::ear::{Asked, Ear, Seen};
use aspis_store::testing::runs;

/// The longest that a test waits for the other thread.
const PATIENCE: Duration = Duration::from_secs(60);

/// A request of which every part tells the number.
fn asked(n: u64) -> Asked {
    Asked {
        key: Key::from_value(Key::MARK | (n % 1_000)).unwrap(),
        ask: n,
        wanted: Wanted {
            pages: n as u32,
            phase: if n.is_multiple_of(3) {
                Phase::Dirty
            } else {
                Phase::Clean
            },
            until: n << 32 | n,
        },
        came: !n,
    }
}

#[test]
fn a_request_is_seen_once() {
    let (ear, mut seen) = (Ear::new(), Seen::default());
    assert_eq!(ear.take(&mut seen), None);
    ear.put(&asked(1));
    assert_eq!(ear.take(&mut seen), Some(asked(1)));
    assert_eq!(ear.take(&mut seen), None);
    // The same words again are another request.
    ear.put(&asked(1));
    assert_eq!(ear.take(&mut seen), Some(asked(1)));
    // The newest wins.
    for n in 2..=9 {
        ear.put(&asked(n));
    }
    assert_eq!(ear.take(&mut seen), Some(asked(9)));
    assert_eq!(ear.take(&mut seen), None);
    // Every value of every part.
    let most = Asked {
        key: Key::from_value(2 * Key::MARK - 1).unwrap(),
        ask: u64::MAX,
        wanted: Wanted {
            pages: u32::MAX,
            phase: Phase::Clean,
            until: u64::MAX,
        },
        came: u64::MAX,
    };
    ear.put(&most);
    assert_eq!(ear.take(&mut seen), Some(most));
}

#[test]
fn none_is_half_read() {
    let last = runs(300_000);
    let ear = Ear::new();
    let end = Instant::now() + PATIENCE;
    let mut found = 0;
    thread::scope(|s| {
        s.spawn(|| (1..=last).for_each(|n| ear.put(&asked(n))));
        let (mut seen, mut before) = (Seen::default(), 0);
        while before < last {
            assert!(Instant::now() < end, "only {before} of {last} came");
            if let Some(is) = ear.take(&mut seen) {
                assert_eq!(is, asked(is.ask), "half of another");
                assert!(is.ask > before, "{} after {before}", is.ask);
                before = is.ask;
                found += 1;
            }
        }
        assert_eq!(ear.take(&mut seen), None);
    });
    println!("{found} of {last} were seen");
}

/// An eventcount that is bound to the server's thread. A receive ends at once
/// if there was an advance since the last one that ended so.
#[derive(Default)]
struct Bell {
    count: Mutex<u64>,
    changed: Condvar,
}

impl Bell {
    fn ring(&self) {
        *self.count.lock().unwrap() += 1;
        self.changed.notify_all();
    }

    /// Waits, but not without end. True: it rang.
    fn wait(&self, seen: &mut u64) -> bool {
        let count = self.count.lock().unwrap();
        let rang = self
            .changed
            .wait_timeout_while(count, PATIENCE, |c| *c == *seen);
        let (count, late) = rang.unwrap();
        *seen = *count;
        !late.timed_out()
    }
}

/// The server looks, and then waits for the bell. A request that comes
/// between the two isn't left lying: every one is followed by a look.
#[test]
fn an_ask_before_a_wait_wakes_the_server() {
    let last = runs(20_000);
    let (ear, bell, heard) = (Ear::new(), Bell::default(), Bell::default());
    let stop = AtomicBool::new(false);
    thread::scope(|s| {
        // The memory server asks again only when it was heard.
        s.spawn(|| {
            let mut answers = 0;
            for n in 1..=last {
                ear.put(&asked(n));
                bell.ring();
                if !heard.wait(&mut answers) {
                    stop.store(true, Ordering::Relaxed);
                    bell.ring();
                    return;
                }
            }
        });
        let (mut seen, mut rung, mut next) = (Seen::default(), 0, 1);
        while next <= last {
            if let Some(is) = ear.take(&mut seen) {
                assert_eq!(is, asked(next));
                next += 1;
                heard.ring();
                continue;
            }
            assert!(bell.wait(&mut rung), "ask {next} lies there");
            assert!(!stop.load(Ordering::Relaxed), "ask {next} lies there");
        }
    });
}
