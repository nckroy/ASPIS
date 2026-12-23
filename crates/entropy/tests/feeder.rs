// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A source that runs `Feeder`'s loop against the service, with a clock of
//! the test's own: the gate opens however little a device gives at a time,
//! and no wakeup is lost.

mod common;

use aspis_entropy::feeder::until_next;
use aspis_entropy::service::interval;
use aspis_entropy::{Answer, Feeder, Kind, Next, Refused, Signal, limits::ROUND};
use common::Bench;

/// A source in its loop.
struct Source {
    feeder: Feeder,
    /// The count of demand that it read before the round.
    read: u64,
    count: u64,
    /// What it does next, and when its wait ends at the latest.
    next: Next,
    until: Option<u64>,
    submissions: u32,
}

impl Source {
    fn new() -> Self {
        Self {
            feeder: Feeder::default(),
            read: 0,
            count: 0,
            next: Next::Submit,
            until: None,
            submissions: 0,
        }
    }

    /// Takes what the service signaled.
    fn hear(&mut self, b: &mut Bench) {
        let demand = |s: &&Signal| **s == Signal::Demand(Kind::VirtioRng);
        self.count += b.signals().iter().filter(demand).count() as u64;
    }

    /// Whether it can go on at this time. A wait that is over begins a
    /// round.
    fn runs(&mut self, now: u64) -> bool {
        match self.next {
            Next::Submit => true,
            Next::Stop => false,
            Next::Wait { .. } => {
                let over = self.until.is_some_and(|u| now >= u);
                if self.count == self.read && !over {
                    return false;
                }
                self.read = self.count;
                self.feeder.begin();
                self.next = Next::Submit;
                true
            }
        }
    }

    /// Submits what `samples` gives.
    fn submit(&mut self, b: &mut Bench, samples: &[u8], lost: bool) {
        self.submissions += 1;
        let answer = match b.give(Kind::VirtioRng, 1, samples) {
            _ if lost => Answer::Lost,
            Ok(more) => Answer::Taken { more },
            Err(Refused::NotWanted) => Answer::NotWanted,
            Err(Refused::Stopped) => Answer::Stopped,
        };
        self.hear(b);
        self.next = self.feeder.answered(answer);
        if let Next::Wait { at_most_ms } = self.next {
            self.until = at_most_ms.map(|ms| b.now + u64::from(ms));
        }
    }
}

/// Answers of 1, 8, 64 and 512 octets each open the gate, with two alarms
/// before it. The most submissions are those of one octet: two start-up
/// tests that fail at their last octet, a third, and 384 bits. With the
/// alarms at the very last moment, one octet before the gate, it is 1,407
/// each time.
#[test]
fn the_gate_opens_however_short_the_answers() {
    // Octets, submissions without an alarm, and rounds of those.
    for (octets, clean, rounds) in [(512, 3, 1), (64, 22, 1), (8, 176, 6), (1, 1408, 44)] {
        for last_moment in [false, true] {
            for alarms in [0, 1, 2] {
                let start = 1024 / octets;
                // An alarm comes in the submission after so many good ones.
                let good = if last_moment { clean - 1 } else { start - 1 } as u32;
                let mut b = Bench::new();
                let began = b.now;
                let mut s = Source::new();
                let (mut done, mut run) = (0, 0);
                while !b.status().open {
                    assert!(s.submissions < 5_000, "the gate stays closed");
                    assert!(b.now < 1_000_000, "the source waits for ever");
                    if !s.runs(b.now) {
                        b.now += 10;
                        continue;
                    }
                    let mut samples = b.device.octets(octets);
                    // Short answers alarm once they are 41 alike.
                    if done < alarms && run + (41_u32).div_ceil(octets as u32) > good {
                        samples.fill(0xee + done as u8);
                    }
                    s.submit(&mut b, &samples, false);
                    run += 1;
                    if b.source(Kind::VirtioRng).alarms > done {
                        done += 1;
                        run = 0;
                    }
                }
                assert_eq!(done, alarms, "{octets} octets");
                let most = clean as u32 * (alarms + 1);
                assert!(s.submissions <= most, "{} of {most}", s.submissions);
                if !last_moment {
                    assert!(s.submissions <= 4_000);
                }
                if alarms == 0 {
                    assert_eq!(s.submissions, clean as u32);
                    let waited = b.now - began;
                    assert_eq!(waited, 1_000 * (rounds - 1), "{octets} octets");
                }
            }
        }
    }
}

/// The service begins to want entropy at every possible moment of the
/// source's round. The source always comes back within a second, or because
/// demand moved.
#[test]
fn no_wakeup_is_lost() {
    for when in 0..200 {
        let mut b = Bench::new();
        let mut s = Source::new();
        let mut asked = None;
        for step in 0..1_000 {
            if step == when {
                // A restore: everything is wanted again. A client's request
                // notices it.
                b.world.restores += 1;
                let _ = b.draw();
                s.hear(&mut b);
                asked = Some(b.now);
            }
            if s.runs(b.now) {
                let samples = b.device.octets(64);
                s.submit(&mut b, &samples, false);
            } else {
                b.now += 10;
            }
            if asked.is_some() && b.draw().is_ok() {
                break;
            }
        }
        let since = b.now - asked.expect("the restore came");
        assert!(b.draw().is_ok(), "step {when}: no output");
        assert!(since <= 1_010, "step {when}: {since} ms");
    }
}

/// An answer that never comes, though the samples may have been taken, holds
/// the source up for a second at most.
#[test]
fn a_lost_answer_is_as_more() {
    let mut b = Bench::new();
    let mut s = Source::new();
    for i in 0..10_000 {
        if b.status().open {
            break;
        }
        if s.runs(b.now) {
            let samples = b.device.octets(8);
            s.submit(&mut b, &samples, i % 3 == 0);
        } else {
            b.now += 10;
        }
    }
    assert!(b.status().open);
    assert!(b.now <= 7_000, "{}", b.now);
}

/// The sampler's register gives nothing in the first `fails` rounds after a
/// restore, ten minutes into the boot, when the sampler's tick is a minute.
/// Its demand has moved once, and doesn't again. Output is back a second
/// after each failure, and not at the next tick.
#[test]
fn a_register_that_gives_nothing_is_tried_again() {
    for fails in 0..5 {
        for tick_took in [0, 400, 2_500] {
            let mut b = Bench::new();
            b.opens();
            b.now = 600_000;
            assert_eq!(interval(b.now), 60_000);
            // So that no due reseed is in the way.
            while b.fresh(Kind::Rndrrs, 512) != Err(Refused::NotWanted) {}
            b.signals();
            b.world.restores += 1;
            assert!(b.draw().is_err());
            let demand = |b: &mut Bench| b.signals().contains(&Signal::Demand(Kind::Rndrrs));
            assert!(demand(&mut b), "the register is wanted");
            let restored = b.now;
            let mut feeder = Feeder::default();
            let mut failed = 0;
            for _ in 0..100 {
                feeder.begin();
                let next = loop {
                    let next = if failed < fails {
                        failed += 1;
                        feeder.nothing()
                    } else {
                        match b.fresh(Kind::Rndrrs, 512) {
                            Ok(more) => feeder.answered(Answer::Taken { more }),
                            Err(_) => feeder.answered(Answer::NotWanted),
                        }
                    };
                    if next != Next::Submit {
                        break next;
                    }
                };
                if b.draw().is_ok() {
                    break;
                }
                assert!(!demand(&mut b), "demand moved again");
                let Next::Wait { at_most_ms } = next else {
                    panic!("{next:?}");
                };
                let again = at_most_ms.map(|ms| b.now + u64::from(ms));
                // The jitter's submission, and a report, may take longer than
                // what is left.
                b.now += tick_took;
                b.now += until_next(interval(b.now), again, b.now);
            }
            assert!(b.draw().is_ok(), "no output after {fails} failures");
            let most = fails * tick_took.max(1_000);
            assert!(b.now - restored <= most, "{} ms", b.now - restored);
        }
    }
}

/// A source that also has a tick waits for whichever comes first, and not at
/// all when its time has passed.
#[test]
fn a_tick_and_a_limit() {
    assert_eq!(until_next(60_000, None, 5_000), 60_000);
    assert_eq!(until_next(60_000, Some(6_000), 5_000), 1_000);
    assert_eq!(until_next(100, Some(6_000), 5_000), 100);
    assert_eq!(until_next(60_000, Some(5_000), 5_000), 0);
    assert_eq!(until_next(60_000, Some(4_000), 5_000), 0);
}

/// A round has 32 submissions, a wait has a limit only after `more`, and a
/// stopped source submits no more.
#[test]
fn a_round() {
    let mut f = Feeder::default();
    let more = Answer::Taken { more: true };
    for _ in 0..3 {
        f.begin();
        for _ in 1..ROUND {
            assert_eq!(f.answered(more), Next::Submit);
        }
        let limit = Some(1_000);
        assert_eq!(f.answered(more), Next::Wait { at_most_ms: limit });
    }
    f.begin();
    assert_eq!(f.answered(Answer::Lost), Next::Submit);
    for enough in [Answer::Taken { more: false }, Answer::NotWanted] {
        f.begin();
        assert_eq!(f.answered(enough), Next::Wait { at_most_ms: None });
    }
    let limit = Some(1_000);
    assert_eq!(f.nothing(), Next::Wait { at_most_ms: limit });
    assert_eq!(f.answered(Answer::Stopped), Next::Stop);
}
