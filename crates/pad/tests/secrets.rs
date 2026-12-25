// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A passphrase, typed where it belongs and where it doesn't. The examples in
//! `secret.rs` show what doesn't compile.

use std::fmt::Debug;

use aspis_pad::{
    Refused,
    cluster::clusters,
    copied::Copied,
    edit::Motion,
    input::Input,
    limits::{Input as Room, Transcript as TranscriptRoom},
    pad::{Done, Pad},
    search::{Direction, Sought},
    secret::SecretLine,
    shown::Shown,
    taste::{Action, KEYS},
    transcript::{Kind, Span, Transcript},
    view::{Size, Wraps},
    wiped::Wiped,
};

const PHRASE: &str = "Correct Horse 9 battery";

/// Whether a debug text or an error shows a part of it.
fn hides(shown: &dyn Debug) {
    for text in [format!("{shown:?}"), format!("{shown:#?}")] {
        for word in PHRASE.split(' ') {
            assert!(!text.contains(word) || word == "9", "{text}");
        }
        // Nor as numbers.
        assert!(!text.contains("67, 111"), "{text}");
    }
}

#[test]
fn a_secret_line_says_only_how_many_dots() {
    let mut line = SecretLine::new();
    for (nth, c) in PHRASE.chars().enumerate() {
        assert_eq!(line.dots(), nth);
        assert!(line.type_text(&c.to_string()));
    }
    hides(&line);
    assert_eq!(format!("{line:?}"), "SecretLine(..)");

    // What it can't have changes nothing, not a part of it either.
    for bad in ["é", "\n", "\t", "\u{7f}", "a\u{301}", "xy漢"] {
        assert!(!line.type_text(bad));
        assert_eq!(line.dots(), PHRASE.len());
    }
    assert!(line.type_text("xy") && line.back() && line.back());
    let phrase = line.finish();
    hides(&phrase);
    assert_eq!(phrase.as_bytes(), Some(PHRASE.as_bytes()));
}

#[test]
fn a_secret_line_can_be_cleared() {
    let mut line = SecretLine::new();
    assert!(!line.back() && line.type_text(""));
    // More than a passphrase may have is counted, and refused by its type.
    for _ in 0..200 {
        assert!(line.type_text("x"));
    }
    assert_eq!(line.dots(), 200);
    line.clear();
    assert_eq!((line.dots(), line.back()), (0, false));
    assert!(line.type_text(PHRASE));
    assert_eq!(line.finish().as_bytes(), Some(PHRASE.as_bytes()));
}

/// People type passphrases into the wrong line. No debug text shows one, and
/// no error.
#[test]
fn a_passphrase_in_the_wrong_line_is_in_no_debug_text() {
    let mut input = Input::new(Room {
        text: 60,
        waiting: 2,
        ..Room::PAD
    })
    .unwrap();
    let mut transcript = Transcript::new(TranscriptRoom::PAD).unwrap();
    input.set_prompt(PHRASE.as_bytes()).unwrap();
    for _ in 0..2 {
        input.type_text(PHRASE).unwrap();
        input.enter().unwrap();
    }
    input.type_text(PHRASE).unwrap();
    for refused in [input.enter(), input.paste(&PHRASE.repeat(9))] {
        assert!(refused.is_err());
        hides(&refused);
    }
    assert_eq!(input.enter(), Err(Refused::TooManyWait));
    input.up(input.layout(80, true)).unwrap();
    input.undo().unwrap();
    hides(&input);
    hides(input.edit());

    let line: Wiped = input.read(&mut transcript).unwrap();
    assert_eq!(&*line, PHRASE);
    hides(&line);
    let span = Span {
        text: PHRASE.as_bytes(),
        kind: Kind::Path,
        names: Some(PHRASE.as_bytes()),
    };
    hides(&span);
    transcript.write(&[span]);
    hides(&transcript);
    for number in 0..transcript.end() {
        let line = transcript.line(number).unwrap();
        hides(&line);
        line.parts().for_each(|part| hides(&part));
        clusters(line.text(), 0).for_each(|c| hides(&c));
    }
}

/// The same over a whole pad: what was typed by mistake is in no debug text,
/// also when it was copied, looked for, written out again and drawn.
#[test]
fn a_pad_and_all_of_it_hides_it() {
    let room = Room {
        text: 60,
        ..Room::PAD
    };
    let size = Size {
        columns: 40,
        rows: 6,
    };
    let mut pad = Pad::new(TranscriptRoom::PAD, Some(room), size, Wraps::PAD).unwrap();
    let mut copied = Copied::new();
    pad.type_text(PHRASE).unwrap();
    pad.act(Action::Enter, &mut copied).unwrap();
    hides(&pad.read());
    pad.type_text(PHRASE).unwrap();
    hides(&pad.type_text(&PHRASE.repeat(9)));
    let start = Action::Go(Motion::Start);
    for action in [start, Action::Mark, Action::Go(Motion::End), Action::Copy] {
        hides(&pad.act(action, &mut copied));
    }
    assert_eq!(copied.text(), PHRASE);
    let search = pad.search(PHRASE, Direction::Backward, false);
    hides(&search);
    let sought = pad.search_on();
    assert!(matches!(sought, Sought::Found(_)));
    hides(&sought);
    pad.act(Action::Mark, &mut copied).unwrap();
    hides(&pad.view().marked(pad.input()));
    let picture = pad.picture().unwrap();
    let mut shown = Shown::new();
    hides(&shown.tell(&picture));
    let rows = picture.rows().map(|nth| picture.row(nth));
    for row in rows.chain([picture.input_row(0)]) {
        let row = row.unwrap();
        hides(&row);
        assert!(row.pieces().count() > 0);
        row.pieces().for_each(|piece| hides(&piece));
    }
    hides(&picture);
    hides(&shown);
    hides(&pad);
    hides(&copied);
    // At the end of a login nothing of it is left to paste.
    copied.clear();
    assert_eq!(pad.act(Action::Paste, &mut copied), Ok(Done::Nothing));
}

/// What is typed where a passphrase belongs comes to no pad, whatever is done
/// with the pad meanwhile.
#[test]
fn a_secret_line_is_no_part_of_a_pad() {
    let size = Size {
        columns: 40,
        rows: 6,
    };
    let mut pad = Pad::new(TranscriptRoom::PAD, Some(Room::PAD), size, Wraps::PAD).unwrap();
    let mut copied = Copied::new();
    let mut line = SecretLine::new();
    for c in PHRASE.chars() {
        assert!(line.type_text(&c.to_string()));
        for (.., action) in KEYS {
            let _ = pad.act(*action, &mut copied);
        }
        for action in [Action::Copy, Action::Paste, Action::Undo, Action::Again] {
            let _ = pad.act(action, &mut copied);
        }
        while let Some(read) = pad.read() {
            assert!(read.is_empty());
        }
    }
    assert_eq!(line.dots(), PHRASE.len());
    assert!(copied.is_empty());
    let input = pad.input().unwrap();
    assert!(input.edit().text().chars().all(|c| c == '\n'));
    let transcript = pad.transcript();
    let mut lines = (transcript.gone()..transcript.end()).map(|n| transcript.line(n).unwrap());
    assert!(lines.all(|line| line.text().is_empty()));
}

/// After Enter the text is where a program takes it, and where the person can
/// bring it back. No undo has it.
#[test]
fn enter_leaves_nothing_to_undo() {
    let mut input = Input::new(Room::PAD).unwrap();
    input.type_text(PHRASE).unwrap();
    input.enter().unwrap();
    assert_eq!(input.undo(), Ok(false));
    assert_eq!((input.edit().text(), input.edit().sets()), ("", 0));
}
