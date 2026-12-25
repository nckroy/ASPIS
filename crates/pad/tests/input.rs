// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The input line against a plain model: one string, a list of what it was
//! before, and lists of lines, everything worked out anew at each step.

mod common;

use aspis_pad::{
    Refused,
    edit::{Motion, Reach, words},
    input::Input,
    limits::{Input as Room, PROMPT, Transcript as TranscriptRoom},
    taste::{INPUT_WRAPS, MARK},
    transcript::{Transcript, Who},
};
use common::{
    Choose, Rng, ceil, floor,
    input::{MOTIONS, Model, REACHES, cleaned, plain_words, some_text},
    octets, runs,
};

#[test]
fn it_is_a_string_and_its_past() {
    let mut refused = [0; 2];
    let (mut entered, mut undone, mut recalled) = (0, 0, 0);
    for seed in 0..runs(600) {
        let rng = &mut Rng(seed);
        let small = Room {
            text: 40 + rng.below(400),
            waiting: 1 + rng.below(6),
            waiting_octets: 1 + rng.below(300),
            earlier: rng.below(8),
            earlier_octets: rng.below(300),
            undo: rng.below(30),
            undo_octets: rng.below(400),
        };
        let room = if rng.one_in(4) { Room::PAD } else { small };
        let mut real = Input::new(room).unwrap();
        let mut model = Model::new(room);
        let mut transcript = Transcript::new(TranscriptRoom {
            octets: 1 << 17,
            lines: 99,
        })
        .unwrap();
        for _ in 0..150 {
            let columns = 2 + rng.below(30);
            let (a, b) = match rng.below(20) {
                0..=6 => {
                    let letter = rng.pick(common::PIECES);
                    let ours = model.insert(&cleaned(letter, false), true);
                    (real.type_text(letter), ours)
                }
                7 => (real.new_line(), model.insert("\n", false)),
                8 => {
                    let text = some_text(rng);
                    (
                        real.paste(&text),
                        model.insert(&cleaned(&text, true), false),
                    )
                }
                9 => {
                    let text = some_text(rng);
                    (
                        real.bring(&text),
                        model.insert(&cleaned(&text, false), false),
                    )
                }
                10 => {
                    assert_eq!(real.again(), model.again(), "seed {seed}");
                    (Ok(()), Ok(()))
                }
                11 | 12 => {
                    let motion = *rng.pick(&MOTIONS);
                    real.go(motion);
                    model.go_to(model.target(motion));
                    (Ok(()), Ok(()))
                }
                13 => {
                    let at = rng.below(model.text.len() + 3);
                    real.go_to(at);
                    model.go_to(at);
                    (Ok(()), Ok(()))
                }
                14 => {
                    let reach = *rng.pick(&REACHES);
                    let range = real.edit().reach(reach);
                    let (from, to) = model.reach(reach);
                    assert_eq!(range, from..to, "seed {seed} {reach:?}");
                    (real.remove(range), model.splice(from, to, "", false))
                }
                15 => {
                    // Any range at all, also one that is none.
                    let (from, to) = (rng.below(90), rng.below(90));
                    let start = floor(&model.text, from);
                    let end = ceil(&model.text, to).max(start);
                    let ours = model.splice(start, end, "", false);
                    (real.remove(from..to), ours)
                }
                16 => {
                    let there = model.undo();
                    undone += usize::from(there);
                    assert_eq!(real.undo(), Ok(there), "seed {seed}");
                    (Ok(()), Ok(()))
                }
                17 => {
                    let down = rng.one_in(2);
                    let layout = real.layout(columns, rng.one_in(2));
                    let ours = model.vertical(layout, down);
                    recalled += usize::from(model.among.is_some());
                    let theirs = if down {
                        real.down(layout)
                    } else {
                        real.up(layout)
                    };
                    assert_eq!(theirs, ours, "seed {seed}");
                    (Ok(()), Ok(()))
                }
                18 => (real.enter(), model.enter()),
                _ => {
                    if rng.one_in(2) {
                        let prompt = octets(rng, 4);
                        let line = String::from_utf8_lossy(&prompt).replace('\t', " ");
                        let line = cleaned(&line, false);
                        let fits = line.len() <= PROMPT;
                        assert_eq!(real.set_prompt(&prompt).is_ok(), fits);
                        if fits {
                            model.prompt = line;
                        }
                    }
                    let number = transcript.end();
                    let line = real.read(&mut transcript);
                    let ours = (!model.waiting.is_empty()).then(|| model.waiting.remove(0));
                    assert_eq!(line.as_deref(), ours.as_deref(), "seed {seed}");
                    if let Some(ours) = ours {
                        // A long one is several lines there.
                        let (mut text, mut said) = (String::new(), String::new());
                        for number in number..transcript.end() {
                            let stored = transcript.line(number).unwrap();
                            assert_eq!(stored.who(), Who::Person);
                            assert_eq!(stored.goes_on(), number + 1 < transcript.end());
                            text += stored.text();
                            said += stored.entered();
                        }
                        assert_eq!(text, model.prompt.clone() + &ours);
                        assert_eq!(said, ours);
                        entered += 1;
                    } else {
                        assert_eq!(transcript.end(), number);
                    }
                    (Ok(()), Ok(()))
                }
            };
            assert_eq!(a, b, "seed {seed}");
            match a {
                Err(Refused::TooLong) => refused[0] += 1,
                Err(Refused::TooManyWait) => refused[1] += 1,
                _ => {}
            }
            model.check(&real, seed);
        }
    }
    let least = refused[0]
        .min(refused[1])
        .min(entered)
        .min(undone)
        .min(recalled);
    assert!(least > 200, "{refused:?} {entered} {undone} {recalled}");
}

/// Undo to the beginning gives the first text back, whatever was done.
#[test]
fn undo_goes_back_to_the_beginning() {
    for seed in 0..runs(500) {
        let rng = &mut Rng(seed);
        let mut input = Input::new(Room::PAD).unwrap();
        let mut texts = vec![(String::new(), 0)];
        for _ in 0..100 {
            let cursor = input.edit().cursor();
            let sets = input.edit().sets();
            match rng.below(6) {
                0..=2 => input.type_text(rng.pick(common::PIECES)).unwrap(),
                3 => input.paste(&some_text(rng)).unwrap(),
                4 => input.go(*rng.pick(&MOTIONS)),
                _ => {
                    let range = input.edit().reach(*rng.pick(&REACHES));
                    input.remove(range).unwrap();
                }
            }
            // The text and the cursor before each set.
            if input.edit().sets() > sets {
                texts.last_mut().unwrap().1 = cursor;
                texts.push((String::new(), 0));
            }
            texts.last_mut().unwrap().0 = input.edit().text().into();
        }
        while let Some((text, _)) = texts.pop() {
            assert_eq!(input.edit().text(), text, "seed {seed}");
            assert_eq!(input.undo(), Ok(!texts.is_empty()));
            if let Some((_, cursor)) = texts.last() {
                assert_eq!(input.edit().cursor(), *cursor, "seed {seed}");
            }
        }
        assert_eq!(input.edit().text(), "");
    }
}

#[test]
fn only_enter_hands_a_line_over() {
    let mut input = Input::new(Room::PAD).unwrap();
    let mut transcript = Transcript::new(TranscriptRoom::PAD).unwrap();
    input.set_prompt(b"$ ").unwrap();
    input.paste("ld\r\npst -s\n").unwrap();
    input.bring("rm\n-all\n").unwrap();
    assert!(input.read(&mut transcript).is_none());
    assert_eq!(input.edit().text(), "ld\npst -s\nrm\u{fffd}-all\u{fffd}");
    input.undo().unwrap();
    input.enter().unwrap();
    assert!(input.waiting().eq(["ld", "pst -s"]));
    // Nothing is in the transcript before a program takes it.
    assert!(transcript.is_empty());
    input.set_prompt(b"2$ ").unwrap();
    assert_eq!(input.read(&mut transcript).as_deref(), Some("ld"));
    let line = transcript.line(0).unwrap();
    assert_eq!(
        (line.text(), line.entered(), line.who()),
        ("2$ ld", "ld", Who::Person)
    );

    // An empty line is one. Three times the same is one earlier line.
    for _ in 0..3 {
        input.enter().unwrap();
        input.type_text("date").unwrap();
        input.enter().unwrap();
    }
    assert_eq!(input.waiting().filter(|l| l.is_empty()).count(), 3);
    for expected in ["date", "pst -s", "ld", "ld"] {
        input.up(input.layout(80, INPUT_WRAPS)).unwrap();
        assert_eq!(input.edit().text(), expected);
    }
}

#[test]
fn a_line_that_was_begun_comes_back() {
    let mut input = Input::new(Room::PAD).unwrap();
    for line in ["one", "two"] {
        input.type_text(line).unwrap();
        input.enter().unwrap();
    }
    input.type_text("begun").unwrap();
    assert_eq!(input.up(input.layout(80, INPUT_WRAPS)), Ok(true));
    assert_eq!(input.up(input.layout(80, INPUT_WRAPS)), Ok(true));
    // Something was changed in an earlier line, and taken back.
    input.type_text("!").unwrap();
    input.undo().unwrap();
    assert_eq!(input.edit().text(), "one");
    assert_eq!(input.down(input.layout(80, INPUT_WRAPS)), Ok(true));
    assert_eq!(input.edit().text(), "two");
    assert_eq!(input.down(input.layout(80, INPUT_WRAPS)), Ok(true));
    assert_eq!((input.edit().text(), input.edit().cursor()), ("begun", 5));
    assert_eq!(input.down(input.layout(80, INPUT_WRAPS)), Ok(false));
}

/// In a text of several rows the arrows move in it, through a short row to
/// the same column, and bring an earlier line only from its edge.
#[test]
fn rows_come_before_earlier_lines() {
    let mut input = Input::new(Room::PAD).unwrap();
    input.type_text("old").unwrap();
    input.enter().unwrap();
    input.paste("abcdef\nx\nghijkl").unwrap();
    for (at, moved) in [(8, "x"), (6, "abcdef")] {
        assert_eq!(input.up(input.layout(80, INPUT_WRAPS)), Ok(true));
        assert_eq!(input.edit().cursor(), at, "{moved}");
    }
    assert_eq!(input.up(input.layout(80, INPUT_WRAPS)), Ok(true));
    assert_eq!(input.edit().text(), "old");
}

#[test]
fn what_doesnt_fit_changes_nothing() {
    let mut input = Input::new(Room::PAD).unwrap();
    let most = "x".repeat(Room::PAD.text);
    input.type_text("a").unwrap();
    assert_eq!(input.paste(&most), Err(Refused::TooLong));
    assert_eq!(input.edit().text(), "a");
    input.undo().unwrap();
    input.paste(&most).unwrap();
    assert_eq!(input.type_text("b"), Err(Refused::TooLong));
    assert_eq!(input.new_line(), Err(Refused::TooLong));
    input.enter().unwrap();
    input.type_text("b").unwrap();
    // Its octets would be past what may wait.
    assert_eq!(input.enter(), Err(Refused::TooManyWait));
    assert_eq!(input.edit().text(), "b");

    let mut input = Input::new(Room::PAD).unwrap();
    input.paste(&"x\n".repeat(17)).unwrap();
    assert_eq!(input.enter(), Err(Refused::TooManyWait));
    assert_eq!(input.waiting().len(), 0);
    input.go(Motion::End);
    input.remove(input.edit().reach(Reach::Before)).unwrap();
    input.remove(input.edit().reach(Reach::Before)).unwrap();
    input.remove(input.edit().reach(Reach::Before)).unwrap();
    input.enter().unwrap();
    assert_eq!(input.waiting().len(), 16);
    assert_eq!(input.set_prompt(&[b'x'; PROMPT + 1]), Err(Refused::TooLong));
    assert_eq!(input.prompt(), "");
}

/// A letter that joins with the one after the cursor moves the cursor behind
/// both.
#[test]
fn an_edit_can_join_characters() {
    let mut input = Input::new(Room::PAD).unwrap();
    input.type_text("🇱").unwrap();
    input.go(Motion::Start);
    input.type_text("🇳").unwrap();
    assert_eq!(input.edit().cursor(), "🇳🇱".len());
    input.undo().unwrap();
    assert_eq!((input.edit().text(), input.edit().cursor()), ("🇱", 0));
}

/// Apollo's words: letters, digits, `$` and `_`, and a `~` before them.
#[test]
fn a_word_is_apollos() {
    let text = "$file, my_file3 ~report/x~y ~ é漢";
    let all: Vec<_> = words(text).map(|w| &text[w]).collect();
    assert_eq!(all, ["$file", "my_file3", "~report", "x", "~y", "é漢"]);
    for seed in 0..runs(500) {
        let text = common::text(&mut Rng(seed), 30);
        let all: Vec<_> = words(&text).map(|w| (w.start, w.end)).collect();
        assert_eq!(all, plain_words(&text), "seed {seed}");
    }
}

#[test]
fn what_is_typed_is_clean_too() {
    let mut input = Input::new(Room::PAD).unwrap();
    input.type_text("a\nb\u{202e}\u{7}").unwrap();
    assert_eq!(input.edit().text().matches(MARK).count(), 3);
    input.set_prompt(b"\x1b[1m$\t").unwrap();
    assert_eq!(input.prompt(), "\u{fffd}[1m$ ");
}

/// A prompt can leave no room for the first character. That row is none that
/// the cursor goes to.
#[test]
fn an_empty_first_row_is_no_row() {
    let mut input = Input::new(Room::PAD).unwrap();
    input.type_text("old").unwrap();
    input.enter().unwrap();
    input.set_prompt(b"$").unwrap();
    input.type_text("漢").unwrap();
    // The end of the line has a row of its own.
    assert_eq!(input.up(input.layout(2, INPUT_WRAPS)), Ok(true));
    assert_eq!(input.edit().cursor(), 0);
    assert_eq!(input.up(input.layout(2, INPUT_WRAPS)), Ok(true));
    assert_eq!(input.edit().text(), "old");
}
