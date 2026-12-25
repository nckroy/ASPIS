// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A search in steps. That it finds the nearest place is what `tests/pad.rs`
//! looks at, on small transcripts. Here are long ones, and ones that change
//! between two steps.

mod common;

use aspis_pad::{
    Refused,
    copied::text_of,
    limits::{SEARCH_STEP, SOUGHT, Transcript as Room},
    search::{Direction, PATTERN_SIGNS, Search, Sought, plain},
    transcript::{Place, Span, Transcript},
};
use common::{Choose, Rng, runs};

const BOTH: [Direction; 2] = [Direction::Forward, Direction::Backward];

fn write(t: &mut Transcript, line: &str) {
    t.write(&[Span::plain(line.as_bytes())]);
}

/// Runs a search to its end, and counts its steps.
fn finish(search: &mut Search, t: &Transcript) -> (Sought, usize) {
    for step in 1..100_000 {
        let sought = search.step(t);
        if sought != Sought::More {
            assert!(!search.is_running());
            return (sought, step);
        }
        assert!(search.is_running());
    }
    panic!("it doesn't end");
}

/// The whole of a full transcript takes as many steps as it has parts, and no
/// step looks at more than its share: whatever is looked for.
#[test]
fn a_step_is_bounded() {
    let mut t = Transcript::new(Room::PAD).unwrap();
    write(&mut t, &"a".repeat(2 << 20));
    let stored: usize = (t.gone()..t.end())
        .map(|n| t.line(n).unwrap().octets())
        .sum();
    // Each step but the last looks at all but one line of its share at least.
    let most = stored / (SEARCH_STEP - (8 << 10)) + 1;
    for direction in BOTH {
        for text in [
            "b".into(),
            "a".repeat(SOUGHT - 1) + "b",
            "b".to_string() + &"a".repeat(255),
        ] {
            let mut search = Search::new(&text, false).unwrap();
            search.start(&t, None, direction);
            let (sought, steps) = finish(&mut search, &t);
            assert_eq!(sought, Sought::Nothing);
            assert!((stored / SEARCH_STEP..=most).contains(&steps), "{steps}");
        }
        let mut search = Search::new(&"A".repeat(SOUGHT), false).unwrap();
        search.start(&t, None, direction);
        assert!(matches!(finish(&mut search, &t), (Sought::Found(_), 1)));
    }
}

/// Lines come, go and are replaced between two steps. What is found is there,
/// all of it, on the right side, and a program that goes on writing keeps no
/// search going.
#[test]
fn the_transcript_changes_meanwhile() {
    let (mut found, mut over, mut gone) = (0, 0, 0);
    for seed in 0..runs(150) {
        let rng = &mut Rng(seed);
        let room = Room {
            octets: 160 << 10,
            lines: 400,
        };
        let mut t = Transcript::new(room).unwrap();
        // Long lines of two letters, and a word that is mostly over a cut.
        let line = |rng: &mut Rng| {
            let mut line = "ab".repeat(rng.below(9_000));
            if rng.one_in(3) {
                let at = (4_090 + rng.below(8)).min(line.len());
                line.insert_str(at, "needle");
            }
            line
        };
        for _ in 0..20 {
            write(&mut t, &line(rng));
        }
        let word = *rng.pick(&["needle", "NEEDLE", "eedleab", "bb"]);
        let direction = *rng.pick(&BOTH);
        let from = Place {
            line: t.gone() + rng.below((t.end() - t.gone()) as usize) as u64,
            at: rng.below(4_096),
        };
        let from = rng.one_in(2).then_some(from);
        let mut search = Search::new(word, false).unwrap();
        search.start(&t, from, direction);
        let mut steps = 0;
        let sought = loop {
            steps += 1;
            assert!(steps < 12, "seed {seed}");
            let sought = search.step(&t);
            if sought != Sought::More {
                break sought;
            }
            for _ in 0..rng.below(6) {
                if rng.one_in(2) {
                    let from = t.end().saturating_sub(rng.below(6) as u64);
                    let new = line(rng);
                    let _ = t.replace(from, &[&[Span::plain(new.as_bytes())]]);
                } else {
                    let before = t.gone();
                    write(&mut t, &line(rng));
                    gone += t.gone() - before;
                }
            }
        };
        if let Sought::Found(range) = sought {
            let there: String = text_of(&t, range.clone()).collect();
            assert_eq!(there.to_lowercase(), word.to_lowercase(), "seed {seed}");
            found += 1;
            over += usize::from(range.start.line < range.end.line);
        } else {
            assert_eq!(sought, Sought::Nothing);
        }
    }
    assert!(
        found > 30 && over > 10 && gone > 100,
        "{found} {over} {gone}"
    );
}

/// A letter with a mark is another one than without. Capitals are the same
/// unless they aren't to be.
#[test]
fn whole_characters_are_found() {
    let mut t = Transcript::new(Room::PAD).unwrap();
    write(&mut t, "cafe\u{301} CAFE 🇳🇱");
    let find = |text: &str, exact: bool| {
        let mut search = Search::new(text, exact).unwrap();
        search.start(&t, None, Direction::Forward);
        match finish(&mut search, &t).0 {
            Sought::Found(range) => Some(range.start.at..range.end.at),
            _ => None,
        }
    };
    assert_eq!(find("cafe", false), Some(7..11));
    assert_eq!(find("cafe", true), None);
    assert_eq!(find("CAFE\u{301}", false), Some(0..6));
    assert_eq!(find("🇳", false), None);
    assert_eq!(find("🇱", false), None);
    assert_eq!(find("🇳🇱", true), Some(12..20));
    assert_eq!(find("", false), None);
    assert_eq!(
        Search::new(&"x".repeat(SOUGHT + 1), false).err(),
        Some(Refused::TooLong)
    );
}

/// Apollo's signs for patterns are kept, and `@` takes that away.
#[test]
fn patterns_are_refused() {
    for sign in PATTERN_SIGNS {
        let text = format!("a{sign}b");
        assert_eq!(plain(&text).err(), Some(Refused::IsPattern), "{text}");
        let text = format!("a@{sign}b");
        assert_eq!(&*plain(&text).unwrap(), format!("a{sign}b"));
    }
    assert_eq!(&*plain("100@% of é ^.|").unwrap(), "100% of é ^.|");
    // Nothing else has a meaning after an `@`, so it can get one.
    for text in ["@", "a@", "@a", "@@@"] {
        assert_eq!(plain(text).err(), Some(Refused::IsPattern), "{text}");
    }
    assert_eq!(&*plain("ada@@example.org").unwrap(), "ada@example.org");
}

/// A word whose beginning was seen in a line that a program has replaced since
/// isn't put together with what is there now. The place between two steps is
/// after another line in each run.
#[test]
fn nothing_is_found_over_a_replaced_line() {
    use aspis_pad::limits::LINE_TEXT;
    // The later part is so long that a step can end before it.
    let rest = "x".repeat(LINE_TEXT - 3);
    let new = "y".repeat(LINE_TEXT) + "dle" + &rest;
    let mut between = 0;
    for before in 0..40 {
        let mut t = Transcript::new(Room::PAD).unwrap();
        (0..before).for_each(|_| write(&mut t, &"x".repeat(LINE_TEXT)));
        let number = t.end();
        write(&mut t, &("x".repeat(LINE_TEXT - 3) + "needle" + &rest));
        let mut search = Search::new("needle", false).unwrap();
        search.start(&t, None, Direction::Forward);
        loop {
            match search.step(&t) {
                Sought::More => {}
                // It was there before the first step was at its end.
                Sought::Found(range) => {
                    let there: String = text_of(&t, range).collect();
                    break assert_eq!(there, "needle");
                }
                Sought::Nothing => {
                    between += 1;
                    break;
                }
            }
            t.replace(number, &[&[Span::plain(new.as_bytes())]])
                .unwrap();
        }
    }
    assert!(between > 10, "{between}");
}

/// Forward, a search ends with the line that was the last when it began.
#[test]
fn what_is_written_meanwhile_is_not_looked_at() {
    let mut t = Transcript::new(Room::PAD).unwrap();
    write(&mut t, &"a".repeat(1 << 19));
    let mut search = Search::new("needle", false).unwrap();
    search.start(&t, None, Direction::Forward);
    for step in 0.. {
        assert!(step < 20);
        // As much as a step looks at.
        write(&mut t, &"needle ".repeat(SEARCH_STEP / 7));
        let sought = search.step(&t);
        if sought != Sought::More {
            assert_eq!(sought, Sought::Nothing);
            break;
        }
    }
    // Whoever looks once more finds it.
    search.start(&t, None, Direction::Forward);
    assert!(matches!(finish(&mut search, &t).0, Sought::Found(_)));
}

/// Backward, what is found begins before the cursor, also when the line under
/// it is another one by the first step. The next place may lie over a part of
/// one that begins too late.
#[test]
fn backward_is_before_the_cursor() {
    let mut t = Transcript::new(Room::PAD).unwrap();
    write(&mut t, &"é".repeat(9));
    let mut search = Search::new("aaa", false).unwrap();
    let from = Place { line: 0, at: 4 };
    search.start(&t, Some(from), Direction::Backward);
    t.replace(0, &[&[Span::plain(&[b'a'; 20])]]).unwrap();
    let start = Place { line: 0, at: 3 };
    let end = Place { line: 0, at: 6 };
    assert_eq!(search.step(&t), Sought::Found(start..end));
}
