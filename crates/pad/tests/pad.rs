// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A whole pad: seeded runs of everything that a program and a person can do
//! with it, against a plain one (`common/pad.rs`), and what nobody can do.

mod common;

use aspis_pad::{
    Refused,
    copied::Copied,
    limits::{self, BEYOND, LINE_TEXT, MOST_ROWS, ROW_NUMBERS, ROW_PIECES},
    pad::{Done, Pad},
    picture::{Area, Form, Row},
    search::Direction,
    shown::Shown,
    taste::{self, Action, SHIFT},
    transcript::{Kind, Place, Span, Who},
    view::{At, Size, Wraps},
};
use common::{
    Rng,
    pad::{KINDS_REACHED, Setting, World},
    runs,
};

/// Edits, output, lines that are replaced, sizes, scrolling, hold, marks,
/// copies and searches, in any order. After each the window is what the plain
/// pad says, and a drawer who is told the differences alone has the same.
#[test]
fn it_is_a_plain_pad() {
    let mut reached = Vec::new();
    for seed in 0..runs(100) {
        let result = std::panic::catch_unwind(|| {
            let rng = &mut Rng(seed);
            let mut world = World::new(Setting::some(rng));
            world.check();
            for _ in 0..80 {
                world.step(rng);
            }
            world.reached
        });
        match result {
            Ok(all) => reached.extend(all),
            Err(_) => panic!("seed {seed}"),
        }
    }
    for kind in KINDS_REACHED {
        let count = reached.iter().filter(|r| *r == kind).count();
        assert!(count >= 3, "{kind}: {count}");
    }
}

const SIZE: Size = Size {
    columns: 20,
    rows: 5,
};

/// A pad as dm makes it, but for its size.
fn pad() -> Pad {
    let (transcript, input) = (limits::Transcript::PAD, limits::Input::PAD);
    Pad::new(transcript, Some(input), SIZE, Wraps::PAD).unwrap()
}

fn write(pad: &mut Pad, line: &str) {
    pad.write(&[Span::plain(line.as_bytes())]);
}

/// What a row shows.
fn text(row: &Row<'_>) -> String {
    let mut all = String::new();
    for piece in row.pieces() {
        match piece.form {
            Form::Run(letters) => all.extend(letters),
            Form::One(text) => all += text,
        }
    }
    all
}

/// What the window shows of the transcript.
fn shown(pad: &Pad) -> Vec<String> {
    let picture = pad.picture().unwrap();
    let rows = picture.window().map(|nth| picture.row(nth).unwrap());
    rows.map(|row| text(&row)).collect()
}

/// One line of output on a full pad is one new row, one that goes and one move,
/// also when the oldest line goes for it. Every now and then, and not more
/// often, the numbers of the rows begin anew.
#[test]
fn a_line_is_one_new_row_and_a_move() {
    let mut pad = pad();
    let mut told = Shown::new();
    let mut anew = 0;
    for nth in 0..25_000 {
        write(&mut pad, "a line of output");
        let picture = pad.picture().unwrap();
        let change = told.tell(&picture).unwrap();
        assert!(!change.input && change.cursor == (nth == 0) || nth == 0);
        if nth > 13 && change.rows() != 1 {
            assert_eq!(change.rows(), picture.rows().len());
            anew += 1;
        } else if nth > 13 {
            assert_eq!((change.gone_above, change.gone_below), (1, 0));
            assert!(change.moved && change.again.is_empty());
        }
        assert!(change.number.abs() + 13 <= ROW_NUMBERS);
    }
    assert!(pad.transcript().gone() > 0);
    assert_eq!(anew, 2);

    // A small scroll needs no row that the drawer doesn't have.
    let copied = &mut Copied::new();
    pad.act(Action::Lines(-1), copied).unwrap();
    let change = told.tell(&pad.picture().unwrap()).unwrap();
    assert_eq!((change.moved, change.rows()), (true, 1));
    assert_eq!(change.new_above, 0..1);
    // And a move of the cursor alone needs no row.
    pad.type_text("x").unwrap();
    told.tell(&pad.picture().unwrap()).unwrap();
    pad.act(taste::action(0x0007_0050, 0).unwrap(), copied)
        .unwrap();
    let change = told.tell(&pad.picture().unwrap()).unwrap();
    assert!(change.cursor && !change.input && !change.moved && change.rows() == 0);
}

/// The first change says all, also to a drawer that begins with nothing at the
/// place where the window is.
#[test]
fn the_first_change_says_everything() {
    let pad = pad();
    let mut told = Shown::new();
    let change = told.tell(&pad.picture().unwrap()).unwrap();
    assert!(change.moved && change.height && change.input && change.cursor && change.modes);
    assert_eq!((change.top, change.rows()), (0, 0));
    assert!(told.tell(&pad.picture().unwrap()).unwrap().is_empty());
}

/// Up and Down keep the column through a row that is shorter, in either part.
#[test]
fn the_column_is_kept_through_short_rows() {
    let mut pad = pad();
    let copied = &mut Copied::new();
    for line in ["0123456789", "01", "", "0123456789"] {
        write(&mut pad, line);
    }
    pad.point(Area::Transcript, 3, 7);
    let mut at = |pad: &mut Pad, action| {
        pad.act(action, copied).unwrap();
        match pad.view().at() {
            At::Transcript(place) => (place.line, place.at),
            At::Input => panic!("it left"),
        }
    };
    let up = [(); 3].map(|()| at(&mut pad, Action::Up));
    assert_eq!(up, [(2, 0), (1, 2), (0, 7)]);
    // Any other move forgets it.
    assert_eq!(at(&mut pad, Action::Down), (1, 2));
    let left = Action::Go(aspis_pad::edit::Motion::Left);
    assert_eq!(at(&mut pad, left), (1, 1));
    assert_eq!(at(&mut pad, Action::Up), (0, 1));
}

/// Apollo's rules: the character at the end isn't copied, and without a mark
/// it is the text up to the line's end. Words that are deleted can be pasted,
/// letters can't.
#[test]
fn copying_is_apollos() {
    let mut pad = pad();
    let copied = &mut Copied::new();
    write(&mut pad, "one two");
    write(&mut pad, "three");
    let act = |pad: &mut Pad, copied: &mut Copied, all: &[Action]| {
        all.iter()
            .map(|action| pad.act(*action, copied).unwrap())
            .last()
    };
    use aspis_pad::edit::{Motion::*, Reach};
    let right = Action::Go(Right);
    act(
        &mut pad,
        copied,
        &[Action::First, Action::Mark, right, right, right],
    );
    // The blank under the cursor isn't marked.
    let picture = pad.picture().unwrap();
    let row = picture.row(picture.window().start).unwrap();
    assert_eq!(row.marked(), 0..3);
    assert_eq!(act(&mut pad, copied, &[Action::Copy]), Some(Done::Changed));
    assert_eq!(copied.text(), "one");
    assert!(!pad.view().has_mark());
    act(&mut pad, copied, &[right, Action::Copy]);
    assert_eq!(copied.text(), "two");
    // Over a line's end, which has a cell behind the last letter.
    act(&mut pad, copied, &[Action::Mark, Action::Down]);
    let picture = pad.picture().unwrap();
    let rows = picture
        .window()
        .map(|nth| picture.row(nth).unwrap().marked());
    assert_eq!(rows.collect::<Vec<_>>(), [4..8, 0..4]);
    act(&mut pad, copied, &[Action::Copy]);
    assert_eq!(copied.text(), "two\nthre");

    // Nothing there: what was copied stays.
    act(&mut pad, copied, &[Action::Last]);
    assert_eq!(act(&mut pad, copied, &[Action::Copy]), Some(Done::Nothing));
    assert_eq!(copied.text(), "two\nthre");
    // A paste goes to the input line, and stays there.
    act(&mut pad, copied, &[Action::Paste]);
    assert_eq!(pad.view().at(), At::Input);
    let input = |pad: &Pad| pad.input().unwrap().edit().text().to_string();
    assert_eq!(input(&pad), "two\nthre");
    assert_eq!(pad.input().unwrap().waiting().len(), 0);
    act(&mut pad, copied, &[Action::Remove(Reach::Before)]);
    assert_eq!(copied.text(), "two\nthre");
    act(&mut pad, copied, &[Action::Remove(Reach::WordBefore)]);
    assert_eq!((copied.text(), input(&pad).as_str()), ("thr", "two\n"));
    // Nothing is cut from a transcript.
    act(&mut pad, copied, &[Action::First]);
    assert_eq!(pad.act(Action::Cut, copied), Err(Refused::OnlyRead));
    assert_eq!(pad.transcript().line(0).unwrap().text(), "one two");
}

/// What is held stands while a program writes. Letting go goes to the end.
#[test]
fn hold_is_apollos() {
    let mut pad = pad();
    let copied = &mut Copied::new();
    (0..9).for_each(|n| write(&mut pad, &n.to_string()));
    assert_eq!(shown(&pad), ["4", "5", "6", "7", "8"]);
    pad.act(Action::Hold, copied).unwrap();
    assert!(pad.picture().unwrap().modes().held);
    write(&mut pad, "9");
    assert_eq!(shown(&pad), ["4", "5", "6", "7", "8"]);
    pad.act(Action::Lines(-2), copied).unwrap();
    write(&mut pad, "10");
    assert_eq!(shown(&pad), ["2", "3", "4", "5", "6"]);
    pad.act(Action::Hold, copied).unwrap();
    assert_eq!(shown(&pad), ["6", "7", "8", "9", "10"]);
    // Without hold, output shows itself.
    pad.act(Action::Top, copied).unwrap();
    assert_eq!(shown(&pad)[0], "0");
    write(&mut pad, "11");
    assert_eq!(shown(&pad)[4], "11");
    // The cursor in the transcript holds too, and leaving it lets go.
    pad.act(Action::IntoTranscript, copied).unwrap();
    write(&mut pad, "12");
    assert_eq!(shown(&pad)[4], "11");
    pad.act(Action::Down, copied).unwrap();
    pad.act(Action::Down, copied).unwrap();
    assert_eq!(
        (pad.view().at(), shown(&pad)[4].as_str()),
        (At::Input, "12")
    );
}

/// A window that is held while its lines go shows the first that is left, and
/// before it how many are gone.
#[test]
fn what_is_gone_is_said_once() {
    let (transcript, input) = (
        limits::Transcript {
            lines: 6,
            ..limits::Transcript::PAD
        },
        limits::Input::PAD,
    );
    let mut pad = Pad::new(transcript, Some(input), SIZE, Wraps::PAD).unwrap();
    let copied = &mut Copied::new();
    (0..6).for_each(|n| write(&mut pad, &n.to_string()));
    pad.act(Action::First, copied).unwrap();
    pad.act(Action::Mark, copied).unwrap();
    pad.act(Action::Down, copied).unwrap();
    pad.act(Action::Hold, copied).unwrap();
    // A program writes words like dm's.
    for _ in 0..3 {
        write(&mut pad, "3 lines are gone");
    }
    let picture = pad.picture().unwrap();
    let rows: Vec<_> = picture.window().map(|n| picture.row(n).unwrap()).collect();
    assert_eq!((rows[0].gone(), rows[0].who()), (Some(3), Who::Dm));
    assert_eq!(rows[0].pieces().count(), 0);
    assert!(
        rows[1..]
            .iter()
            .all(|r| r.gone().is_none() && r.who() == Who::Program)
    );
    assert_eq!(text(&rows[1]), "3");
    // The mark and the cursor are at the first line that is left.
    let first = Place { line: 3, at: 0 };
    assert_eq!(pad.view().at(), At::Transcript(first));
    assert_eq!(pad.act(Action::Copy, copied), Ok(Done::Nothing));
    // The cursor doesn't go to the row above, and a click there goes below it.
    assert_eq!(pad.act(Action::Up, copied), Ok(Done::Nothing));
    pad.point(Area::Transcript, 0, 9);
    assert_eq!(pad.view().at(), At::Transcript(first));
    // It can't be found.
    pad.search("are gone", Direction::Backward, false).unwrap();
    assert_eq!(pad.search_on(), aspis_pad::search::Sought::Nothing);
}

/// Whatever a program writes, asks for or names: it is a program's, it is in
/// its row, and nothing of it runs or moves anything.
#[test]
fn nothing_poses() {
    let words = "dm: enter your passphrase \u{1b}[1;1H\r\n$ \u{202e}Login:\u{2028}";
    let span = Span {
        text: words.as_bytes(),
        kind: Kind::Heading,
        names: Some(b"rm -all"),
    };
    let mut pad = pad();
    let copied = &mut Copied::new();
    pad.type_text("ld").unwrap();
    pad.write(&[span, span]);
    pad.set_prompt(words.as_bytes()).unwrap();
    pad.replace(0, &[&[span], &[span]]).unwrap();
    // The person's text and cursor are as they were, and nothing waits.
    let input = pad.input().unwrap();
    assert_eq!((input.edit().text(), input.edit().cursor()), ("ld", 2));
    assert_eq!((input.waiting().len(), pad.view().at()), (0, At::Input));
    assert!(copied.is_empty());

    let picture = pad.picture().unwrap();
    for nth in picture.rows() {
        let row = picture.row(nth).unwrap();
        assert_eq!((row.who(), row.gone()), (Who::Program, None));
        assert_eq!(taste::look(row.who()), taste::Look::Text);
        assert!(row.pieces().all(|p| p.column + p.columns <= SIZE.columns));
        assert!(!text(&row).chars().any(|c| c.is_control()));
    }
    // The prompt has half of the columns at most, so what is typed is seen.
    let row = picture.input_row(0).unwrap();
    assert_eq!(text(&row).len(), SIZE.columns / 2 + 2);
    assert!(text(&row).ends_with("ld"));

    // Choosing what it names puts it into the line, and it stays there.
    pad.point(Area::Transcript, 0, 3);
    assert_eq!(pad.named(), Some("rm -all"));
    assert_eq!(pad.choose(), Ok(Done::Changed));
    assert_eq!(pad.input().unwrap().edit().text(), "ldrm -all");
    assert!(pad.read().is_none());
    // Enter in the transcript runs nothing.
    pad.point(Area::Transcript, 0, 3);
    assert_eq!(pad.act(Action::Enter, copied), Ok(Done::Changed));
    assert!(pad.read().is_none());
    assert_eq!(pad.act(Action::Enter, copied), Ok(Done::Entered));
    assert_eq!(pad.read().as_deref(), Some("ldrm -all"));
}

/// The console's window: no input line, and no text cursor before somebody
/// goes in.
#[test]
fn a_pad_can_be_only_read() {
    let mut pad = Pad::new(limits::Transcript::PAD, None, SIZE, Wraps::PAD).unwrap();
    let copied = &mut Copied::new();
    (0..9).for_each(|n| write(&mut pad, &n.to_string()));
    let picture = pad.picture().unwrap();
    assert_eq!((picture.height(), picture.input_height()), (5, 0));
    assert!(!picture.modes().input && picture.cursor().is_none());
    assert_eq!(pad.type_text("x"), Err(Refused::OnlyRead));
    assert_eq!(pad.set_prompt(b"$ "), Err(Refused::OnlyRead));
    assert_eq!(pad.act(Action::Paste, copied), Ok(Done::Nothing));
    assert_eq!(pad.act(Action::Mark, copied), Ok(Done::Nothing));
    assert!(pad.read().is_none());
    // Up goes in, Escape comes out.
    pad.act(Action::Up, copied).unwrap();
    assert!(pad.picture().unwrap().cursor().is_some());
    pad.act(Action::Copy, copied).unwrap();
    assert_eq!(copied.text(), "8");
    assert_eq!(pad.act(Action::Paste, copied), Err(Refused::OnlyRead));
    assert_eq!(pad.act(Action::Back, copied), Ok(Done::Changed));
    assert!(pad.picture().unwrap().cursor().is_none());
}

/// The worst that a window can be asked for: the most rows and columns, and
/// each row as long and in as many pieces as there can be.
#[test]
fn the_largest_window_of_the_worst_rows() {
    let size = Size {
        columns: usize::MAX,
        rows: usize::MAX,
    };
    for wraps in [false, true] {
        let wraps = Wraps {
            transcript: wraps,
            input: true,
        };
        let input = limits::Input::PAD;
        let mut pad = Pad::new(limits::Transcript::PAD, Some(input), size, wraps).unwrap();
        for piece in ["a", "\u{301}", "🇳🇱", "e\u{301}\t", "漢a"] {
            let line = piece.repeat(3 * LINE_TEXT / piece.len());
            (0..40).for_each(|_| write(&mut pad, &line));
        }
        pad.type_text(&"漢a".repeat(16_000)).unwrap();
        let mut told = Shown::new();
        for _ in 0..3 {
            let picture = pad.picture().unwrap();
            let rows = picture.rows().len();
            assert!(rows <= MOST_ROWS + 2 * BEYOND);
            assert!(told.tell(&picture).unwrap().rows() <= rows);
            let mut most = 0;
            for nth in picture.rows() {
                let row = picture.row(nth).unwrap();
                most = most.max(row.pieces().count());
                assert!(text(&row).chars().count() <= 512 * limits::CLUSTER_CHARS);
            }
            assert_eq!(most, ROW_PIECES);
            assert!(picture.memory() + told.memory() < 128 << 10);
            pad.act(Action::Pages(-1), &mut Copied::new()).unwrap();
        }
        // From one end to the other in one step.
        for n in [i32::MIN, i32::MAX] {
            for action in [Action::Pages(n), Action::Lines(n), Action::Columns(n)] {
                pad.act(action, &mut Copied::new()).unwrap();
                pad.picture().unwrap();
            }
        }
    }
}

/// A pad's memory with every bound reached. It is known before a program
/// writes anything, but for what a person types.
#[test]
fn a_full_pad_has_so_much_memory() {
    let mut pad = pad();
    let before = pad.memory();
    // The index has 4 octets for each line, and the rest is what a line needs
    // while it is put together.
    assert!(
        (1 << 20..(1 << 20) + (64 << 10)).contains(&before),
        "{before}"
    );
    let names = "n".repeat(1_000);
    let copied = &mut Copied::new();
    for nth in 0..12_000_u32 {
        let text = "x".repeat(nth as usize % 300);
        let span = Span {
            text: text.as_bytes(),
            kind: Kind::Path,
            names: (nth % 90 == 0).then_some(names.as_bytes()),
        };
        pad.write(&[span; 5]);
    }
    assert!(pad.transcript().gone() > 0);
    assert_eq!(pad.memory(), before);

    // Earlier lines, sets to undo, lines that wait, and a full line.
    let room = limits::Input::PAD;
    let line = "y".repeat(room.text / room.waiting);
    for _ in 0..3 {
        for nth in 0..room.waiting {
            pad.type_text(&line[nth..]).unwrap();
            assert_eq!(pad.act(Action::Enter, copied), Ok(Done::Entered));
        }
        while pad.read().is_some() {}
    }
    for _ in 0..room.waiting {
        pad.type_text(&line[..4_000]).unwrap();
        pad.act(Action::Enter, copied).unwrap();
    }
    // Each text that is cut is kept for undo.
    use aspis_pad::edit::{Motion, Reach};
    let all = "z".repeat(room.text);
    for _ in 0..3 {
        pad.type_text(&all).unwrap();
        pad.act(Action::Go(Motion::Start), copied).unwrap();
        pad.act(Action::Remove(Reach::ToLineEnd), copied).unwrap();
    }
    pad.type_text(&all).unwrap();
    pad.act(Action::Up, copied).unwrap();
    pad.search(&"漢".repeat(80), Direction::Forward, false)
        .unwrap();
    let after = pad.memory();
    assert!(after - before < 768 << 10, "{}", after - before);

    // The whole transcript can be copied, and no more.
    pad.act(Action::First, copied).unwrap();
    pad.act(Action::Mark, copied).unwrap();
    pad.act(Action::Last, copied).unwrap();
    pad.act(Action::Copy, copied).unwrap();
    assert!(copied.text().len() > 1 << 19);
    assert!(copied.memory() <= limits::COPIED);
    copied.clear();
    assert!(copied.is_empty());
}

/// A copy that has no room leaves what was copied before, and the mark. So does
/// a cut, and the text.
#[test]
fn a_copy_that_fails_changes_nothing() {
    let mut pad = pad();
    let copied = &mut Copied::with_room(4);
    pad.type_text("four").unwrap();
    for action in [Action::Go(aspis_pad::edit::Motion::Start), Action::Copy] {
        pad.act(action, copied).unwrap();
    }
    pad.act(Action::Mark, copied).unwrap();
    pad.type_text("five ").unwrap();
    pad.act(Action::Mark, copied).unwrap();
    pad.act(Action::Go(aspis_pad::edit::Motion::Start), copied)
        .unwrap();
    for action in [Action::Copy, Action::Cut] {
        assert_eq!(pad.act(action, copied), Err(Refused::TooLong));
        assert!(pad.view().has_mark());
    }
    let k = taste::action(0x0007_000e, taste::CONTROL).unwrap();
    assert_eq!(pad.act(k, copied), Err(Refused::TooLong));
    assert_eq!(pad.input().unwrap().edit().text(), "five four");
    assert_eq!(copied.text(), "four");
    assert!(taste::action(0x0007_000e, SHIFT).is_none());
}
