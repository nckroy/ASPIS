// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm says of the next shell, against what the root server does (ADR 0082,
//! rule 1): never a shorter time than the real one, and nothing where a pad has a
//! shell.

use aspis_boot::again::{Again, LONGEST_MS, wait_ms};
use aspis_dm::{
    next::START_MS,
    pads::{By, For, Pads},
};
use aspis_pad::view::Size;

const MS: u64 = 1_000_000;
const SIZE: Size = Size {
    columns: 80,
    rows: 20,
};

fn by(program: u16, session: u64) -> By {
    By { program, session }
}

/// The last line of a pad.
fn last(pads: &Pads, number: u32) -> String {
    let text = pads.get(number).unwrap().text();
    let line = text.transcript().end() - 1;
    text.transcript().line(line).unwrap().text().into()
}

/// What dm says of the next shell once somebody opens a pad for one.
fn says(pads: &mut Pads, now: u64) -> Option<String> {
    let pad = pads.create(For::Shell, SIZE).unwrap();
    let says = pads.next_shell(now, pad);
    pads.close(pad);
    says
}

/// The seconds in dm's words, if the last line is that.
fn seconds(line: &str) -> Option<u64> {
    let rest = line.strip_prefix("The next shell starts in at most ")?;
    rest.split(' ').next()?.parse().ok()
}

#[test]
fn a_pad_says_when_the_next_shell_starts() {
    let mut pads = Pads::new();
    let pad = pads.create(For::Shell, SIZE).unwrap();
    let mut now = 5 * MS;
    let mut said = Vec::new();
    for run in 1..=12 {
        pads.open(now, by(1, run), true).unwrap();
        now += 10 * MS;
        pads.ended(now, 1);
        let line = last(&pads, pad);
        said.push(seconds(&line).unwrap_or_else(|| panic!("{line}")));
        // The root server's wait, and the time of a start.
        now += (wait_ms(run as u16) + START_MS) * MS;
        assert_eq!(line.contains("4095"), run >= 11, "{line}");
    }
    assert_eq!(said, [2, 2, 2, 2, 3, 5, 8, 14, 27, 53, 61, 61]);
    // Whoever takes the pad over has no use for it.
    pads.open(now, by(1, 20), true).unwrap();
    pads.open(now, by(2, 21), true).unwrap();
    pads.ended(now, 1);
    assert_eq!(last(&pads, pad), "The shell has ended.");
    assert!(pads.get(pad).unwrap().has_program());
    // The next pad that finds none free: the one that comes first counts.
    assert!(seconds(&says(&mut pads, now).unwrap()).is_some());
}

/// The next shell is for the pad that has waited longest, so its time says nothing
/// of another one.
#[test]
fn only_the_first_pad_that_waits_hears_of_the_next_shell() {
    let mut pads = Pads::new();
    pads.open(0, by(1, 1), true).unwrap();
    pads.ended(MS, 1);
    let first = pads.create(For::Shell, SIZE).unwrap();
    let second = pads.create(For::Shell, SIZE).unwrap();
    assert!(pads.next_shell(MS, first).is_some());
    assert_eq!(pads.next_shell(MS, second), None);
    pads.close(first);
    assert!(pads.next_shell(MS, second).is_some());
}

/// A shell that was done is there again at once, and its row is as it was.
#[test]
fn after_a_logout_the_next_shell_is_soon_there() {
    let mut pads = Pads::new();
    let mut now = 0;
    // Eight in a minute.
    for run in 1..=8 {
        let pad = pads.create(For::Shell, SIZE).unwrap();
        pads.open(now, by(1, run), true).unwrap();
        now += 7_000 * MS;
        pads.close(pad);
        pads.ended(now, 1);
        let words = says(&mut pads, now).unwrap();
        assert_eq!(words, "The next shell starts in at most 2 seconds.");
    }
}

#[test]
fn a_program_that_isnt_a_shell_has_no_such_line() {
    let mut pads = Pads::new();
    let pad = pads.create(For::Program(3), SIZE).unwrap();
    pads.open(0, by(3, 1), false).unwrap();
    pads.ended(1, 3);
    assert_eq!(last(&pads, pad), "The program has ended.");
    assert_eq!(says(&mut pads, 1), None);
}

/// Nor is a time said that is over.
#[test]
fn a_time_that_is_over_isnt_said() {
    let mut pads = Pads::new();
    pads.open(0, by(1, 1), true).unwrap();
    pads.ended(MS, 1);
    let by = MS + (100 + START_MS) * MS;
    assert!(says(&mut pads, by).unwrap().contains("at most 1 second."));
    assert_eq!(says(&mut pads, by + 1), None);
}

/// Random lives of a shell, where the root server knows of a shorter life than dm
/// does, by less than its questions take: dm never says a shorter wait than the
/// real one.
#[test]
fn seeded_lives_are_never_promised_too_soon() {
    let scale: u64 = std::env::var("KSCHED_RUNS_SCALE").map_or(1, |n| n.parse().expect("a number"));
    let mut equal = 0;
    for seed in 1..=200 * scale {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut pads = Pads::new();
        let mut root = Again::new();
        let mut now = 0;
        for run in 1..=60 {
            let pad = pads.create(For::Shell, SIZE).unwrap();
            pads.open(now, by(1, run), true).unwrap();
            let up = [below(1_000), below(200_000), 60_000, 139_999][below(4) as usize];
            let known = up.saturating_sub(below(60_000));
            now += up * MS;
            let done = below(4) == 0;
            let wait = match done {
                true => {
                    pads.close(pad);
                    root.done(now / MS, known)
                }
                false => root.failed(known),
            };
            pads.ended(now, 1);
            let words = match done {
                true => says(&mut pads, now),
                false => pads.next_shell(now, pad),
            };
            let words = words.unwrap();
            let says = seconds(&words).unwrap() * 1_000;
            assert!(says >= wait + START_MS, "seed {seed}: {says} {wait}");
            assert!(says <= LONGEST_MS + START_MS);
            equal += u64::from(says < wait + START_MS + 1_000);
            pads.close(pad);
            now += (wait + below(START_MS)) * MS;
        }
    }
    // And mostly it says just that.
    assert!(equal > 60 * 200 * scale / 2, "{equal}");
}

/// Of a program of the process manager's dm works nothing out: that one says it.
#[test]
fn the_process_manager_says_it_for_its_own() {
    let mut pads = Pads::new();
    let pad = pads.create(For::Shell, SIZE).unwrap();
    for session in 1..=20 {
        pads.open(0, by(5, session), true).unwrap();
        pads.program_ended(MS, 5, None, Some(7_000 * MS));
        // And a moment to start.
        let words = "The next shell starts in at most 8 seconds.";
        assert_eq!(last(&pads, pad), words);
    }
    // It may have nothing to say, and then dm says no more than the end.
    pads.open(0, by(5, 21), true).unwrap();
    pads.program_ended(MS, 5, None, None);
    assert_eq!(last(&pads, pad), "The shell has ended.");
    assert_eq!(says(&mut pads, MS), None);
}

/// One that ended before it asked for a pad is spoken of where it was waited for.
#[test]
fn a_program_that_never_came() {
    let mut pads = Pads::new();
    let first = pads.create(For::Shell, SIZE).unwrap();
    let second = pads.create(For::Shell, SIZE).unwrap();
    let before = last(&pads, second);
    pads.program_ended(MS, 5, Some("The shell couldn't start."), Some(MS));
    assert!(last(&pads, first).starts_with("The next shell starts in at most"));
    assert_eq!(last(&pads, second), before);
    // Nobody waits, and nobody hears.
    pads.close_all();
    pads.program_ended(MS, 5, Some("The shell couldn't start."), Some(MS));
    let page = pads.create(For::Nobody, SIZE).unwrap();
    pads.program_ended(MS, 5, Some("The shell couldn't start."), Some(MS));
    assert!(!last(&pads, page).contains("shell"));
}

/// The next person's window says nothing of the last one's shells.
#[test]
fn a_program_of_an_older_login_is_forgotten() {
    let mut pads = Pads::new();
    pads.create(For::Shell, SIZE).unwrap();
    pads.open(0, by(5, 1), true).unwrap();
    pads.open(0, by(6, 1), true).unwrap();
    pads.program_ended(MS, 5, None, Some(50_000 * MS));
    pads.close_all();
    for program in [5, 6, 7] {
        pads.forget_program(2 * MS, program);
    }
    assert_eq!(pads.programs(), [None; 16]);
    let pad = pads.create(For::Shell, SIZE).unwrap();
    assert!(!pads.get(pad).unwrap().has_program());
    assert_eq!(says(&mut pads, 3 * MS), None);
}
