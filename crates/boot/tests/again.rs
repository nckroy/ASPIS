// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process manager's exception (ADR 0082, rule 1; C46a): it is never given up, and
//! waits longer after each end in a row. The waits as a table, the policy
//! against a slow model over random ends, and a process manager in the plan until its run
//! numbers are used up.

mod common;

use aspis_boot::again::{Again, DONE, FIRST_MS, LONGEST_MS, WORKED_MS, wait_ms};
use aspis_boot::badge::Run;
use aspis_boot::env::MAX_RUN;
use aspis_boot::manifest::types::*;
use aspis_boot::plan::*;
use aspis_boot::supervise::Supervisor;
use common::boot::{Boot, after};
use common::*;

const NOW: u64 = 1_000_000;

/// The marks of the process manager's entry, on any other.
fn manager(name: &str) -> Entry<'static> {
    let mut e = after(name, &[]);
    e.never_given_up = true;
    e.stop_within_ms = 200;
    e.serves = seq(vec![served("main", 100)]);
    e.executable = s(aspis_boot::programs::PROGRAMS_PROGRAM);
    e.lifecycle = true;
    e.liveness_ms = Some(20_000);
    e
}

fn policy() -> Supervisor {
    Supervisor::new(&manifest_of(vec![manager("programs")]), 1)
}

/// The end of a run that was up, and answered for so long.
fn end(how: How, worked_ms: u64) -> End {
    End {
        run: Run { entry: 0, run: 1 },
        class: Class::Restart,
        critical: false,
        how,
        was_up: true,
        worked_ms: Some(worked_ms),
        asked: AskedFor::Nothing,
        with_manager: false,
        unanswered: false,
        spared: false,
        restored: false,
    }
}

fn waits(verdict: Verdict) -> u64 {
    match verdict {
        Verdict::Restart { after_ms } => after_ms,
        other => panic!("{other:?}"),
    }
}

/// 0.1 s, twice as long each time, a minute at most, and that for ever.
const TABLE: [u64; 14] = [
    100, 200, 400, 800, 1_600, 3_200, 6_400, 12_800, 25_600, 51_200, 60_000, 60_000, 60_000, 60_000,
];

#[test]
fn the_waits() {
    for (row, wait) in (1..).zip(TABLE) {
        assert_eq!(wait_ms(row), wait, "{row}");
    }
    assert_eq!([wait_ms(65), wait_ms(u16::MAX)], [LONGEST_MS; 2]);

    // The same of the policy, whatever it ended of, and however far apart.
    let hows = [
        How::Fault(common::boot::FAULT),
        How::Exit(1),
        How::Unanswering,
        How::Failed(3),
        How::CutOff,
    ];
    for apart in [0, 1, 59_999, 60_001, 3_600_000] {
        let mut p = policy();
        for (n, wait) in (0..).zip(TABLE) {
            let how = hows[n as usize % hows.len()];
            assert_eq!(waits(p.on_end(NOW + n * apart, &end(how, 59_999))), wait);
            assert_eq!(p.past(), None);
        }
        // One that worked for a minute begins the row anew.
        let worked = p.on_end(NOW, &end(hows[0], WORKED_MS));
        assert_eq!(waits(worked), FIRST_MS);
        assert_eq!(waits(p.on_end(NOW, &end(hows[0], 0))), 2 * FIRST_MS);
    }
}

/// Eight logouts in a minute make nobody wait, and one shell that is always done
/// at once waits longer and longer all the same.
#[test]
fn a_process_manager_that_is_done_is_there_again_at_once() {
    let done = end(How::Exit(0), 300);
    let mut p = policy();
    for minute in 0..5 {
        for n in 0..u64::from(DONE) {
            let now = NOW + minute * 60_000 + n * 7_000;
            assert_eq!(waits(p.on_end(now, &done)), FIRST_MS);
        }
    }
    // They leave the row of those that failed as it is.
    let crash = end(How::Exit(1), 300);
    let mut p = policy();
    assert_eq!([0, 1].map(|n| waits(p.on_end(NOW + n, &crash))), [100, 200]);
    assert_eq!(waits(p.on_end(NOW + 2, &done)), FIRST_MS);
    assert_eq!(waits(p.on_end(NOW + 3, &crash)), 400);

    let mut p = policy();
    let mut now = NOW;
    let mut starts = 0;
    while now < NOW + 600_000 {
        now += waits(p.on_end(now, &done));
        starts += 1;
    }
    // Eight for each minute, and those that failed besides.
    assert!((60..=110).contains(&starts), "{starts}");
    // One that exits so before it was up isn't done.
    let mut p = policy();
    let early = End {
        was_up: false,
        ..done
    };
    assert_eq!(
        [0, 1, 2].map(|n| waits(p.on_end(n, &early))),
        [100, 200, 400]
    );
}

/// What somebody asked for, or that dm ended, doesn't count, and what comes after
/// it is a new row. dm's next run knows nothing of the old one.
#[test]
fn a_new_dm_begins_a_new_row() {
    let crash = end(How::Exit(1), 0);
    let others = [
        End {
            with_manager: true,
            ..crash
        },
        End {
            asked: AskedFor::Restart,
            ..crash
        },
    ];
    for other in others {
        let mut p = policy();
        for wait in TABLE {
            assert_eq!(waits(p.on_end(NOW, &crash)), wait);
        }
        assert_eq!(waits(p.on_end(NOW, &other)), 0);
        assert_eq!(waits(p.on_end(NOW, &crash)), FIRST_MS);
    }
    // A stop is a stop.
    let stop = End {
        asked: AskedFor::Stop,
        ..crash
    };
    assert_eq!(policy().on_end(NOW, &stop), Verdict::GoOn);
}

/// The plan ends a dm that misses an answer, and the process manager isn't given up for it:
/// it waits for the next dm (`one_answer_that_dm_misses_leaves_the_process_manager_running` in
/// `recovery.rs`).
#[test]
fn it_waits_for_a_dm_that_doesnt_answer() {
    let mut p = policy();
    let mint = Step::Mint {
        client: 0,
        grant: 0,
        manager: 1,
        at: 100,
        within_ms: 5_000,
    };
    let silent = End {
        how: How::NotStarted(Why::NoAnswer(mint)),
        was_up: false,
        unanswered: true,
        ..end(How::Exit(1), 0)
    };
    for n in 0..100 {
        assert_eq!(p.on_end(NOW + n, &silent), Verdict::GoOn);
        assert_eq!(p.past(), None);
        assert!(!p.on_grants(0, false));
    }
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// How often the nightly runs more seeds.
fn scale() -> u64 {
    let var = std::env::var("KSCHED_RUNS_SCALE").ok();
    var.map_or(1, |n| n.parse().expect("a number"))
}

/// Random ends against a model that keeps all of them in a list and looks back.
#[test]
fn seeded_ends_wait_as_long_as_the_model_says() {
    #[derive(Clone, Copy, PartialEq)]
    enum Was {
        Failed,
        Done,
        New,
    }
    for seed in 1..=300 * scale() {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut p = policy();
        let mut now = rng.below(1 << 40);
        // Each that ended, whether it had worked for a minute, and when.
        let mut all: Vec<(Was, bool, u64)> = Vec::new();
        // When the minute began in which runs that are done are counted, and how
        // many there were.
        let mut minute = (0, 0);
        for _ in 0..200 {
            now += [0, 50, 5_000, 70_000][rng.below(4) as usize] * rng.below(3);
            let worked = [0, 59_999, 60_000, 500_000][rng.below(4) as usize];
            let (was, e) = match rng.below(20) {
                0 => (
                    Was::New,
                    End {
                        with_manager: true,
                        ..end(How::Exit(1), worked)
                    },
                ),
                1..=9 => (Was::Done, end(How::Exit(0), worked)),
                _ => (Was::Failed, end(How::Unanswering, worked)),
            };
            let mut was = was;
            if was == Was::Done {
                if minute.1 == 0 || now - minute.0 >= 60_000 {
                    minute = (now, 0);
                }
                minute.1 += 1;
                if minute.1 > 8 {
                    was = Was::Failed;
                }
            }
            if was == Was::New {
                minute = (0, 0);
            }
            all.push((was, worked >= 60_000, now));
            let mut row = 0;
            for (was, worked, _) in all.iter().rev() {
                match was {
                    Was::New => break,
                    Was::Done => {}
                    Was::Failed => {
                        row += 1;
                        if *worked {
                            break;
                        }
                    }
                }
            }
            let want = match was {
                Was::New => 0,
                Was::Done => 100,
                Was::Failed => (0..row - 1).fold(100_u64, |ms, _| (ms * 2).min(60_000)),
            };
            assert_eq!(waits(p.on_end(now, &e)), want, "seed {seed}");
        }
    }
}

/// dm works the same waits out from what it sees.
#[test]
fn whoever_sees_the_same_ends_says_the_same_waits() {
    let mut p = policy();
    let mut again = Again::new();
    let mut rng = Rng(77);
    let mut now = NOW;
    for _ in 0..1_000 {
        now += rng.below(30_000);
        let worked = rng.below(70_000);
        let (how, says) = match rng.below(2) {
            0 => (How::Exit(0), again.done(now, worked)),
            _ => (How::Unanswering, again.failed(worked)),
        };
        assert_eq!(waits(p.on_end(now, &end(how, worked))), says);
    }
}

/// In the plan: a process manager that crashes as soon as it is up starts again and again,
/// about once a minute, until its run numbers are used up. An ordinary entry
/// beside it is given up after its fourth end.
#[test]
fn a_process_manager_that_always_crashes_goes_on_until_its_run_numbers_end() {
    let mut other = after("other", &[]);
    other.restart_bound = None;
    let mut b = Boot::new(vec![manager("programs"), other]);
    b.go();
    b.ready("programs");
    b.ready("other");
    for run in 1..4 {
        b.fault("other");
        b.pass(1_000);
        assert_eq!(b.run_of("other"), run + 1);
        b.ready("other");
    }
    b.fault("other");
    b.pass(100_000);
    assert_eq!(b.run_of("other"), 4);

    for run in 1..MAX_RUN {
        assert_eq!(b.run_of("programs"), run);
        b.lines();
        b.fault("programs");
        let wait = wait_ms(run);
        b.pass(wait - 1);
        assert_eq!(b.run_of("programs"), run, "too early");
        b.pass(1);
        assert_eq!(b.run_of("programs"), run + 1, "{:?}", b.log);
        b.ready("programs");
    }
    b.lines();
    b.fault("programs");
    b.pass(10 * LONGEST_MS);
    assert_eq!(b.run_of("programs"), MAX_RUN);
    assert!(matches!(b.state("programs"), State::Stopped(_)));
}

/// A run that hangs is ended by the root server's question, and waits like any
/// other.
#[test]
fn a_process_manager_that_hangs_waits_longer_each_time() {
    let mut b = Boot::new(vec![manager("programs")]);
    b.go();
    b.answer = Box::new(|s| match s {
        Step::Alive { .. } => Outcome::NoAnswer,
        _ => Outcome::Done,
    });
    let mut apart = Vec::new();
    for run in 1..=9 {
        b.ready("programs");
        let from = b.now;
        for _ in 0..400_000 / 50 {
            b.pass(50);
            if b.run_of("programs") > run {
                break;
            }
        }
        assert_eq!(b.run_of("programs"), run + 1, "{:?}", b.log);
        apart.push(b.now - from);
    }
    // The hang takes the same time each time, so what grows is the wait.
    let hang = apart[0] - 100;
    let waits: Vec<u64> = apart.iter().map(|ms| ms - hang).collect();
    for (got, want) in waits.iter().zip(TABLE) {
        assert!(got.abs_diff(want) <= 50, "{waits:?}");
    }
}
