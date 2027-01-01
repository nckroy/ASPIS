// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pad in relief: that everything it can say has its place, with letters of 9
//! by 19 and with smaller ones; which box has the keys; how light falls on its edges; and
//! what it takes to send and to draw it.
//!
//! The numbers and the colors stand here once more, as the drawing has them, so
//! that a mistake doesn't agree with itself.

mod common;
#[path = "../../login/tests/common/mod.rs"]
mod login;
#[path = "common/sheet.rs"]
mod sheet;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use std::path::PathBuf;

use aspis_dm::{
    look::{LETTERS, Letters, Sizes},
    person::Person,
    relief,
    root::entry_area,
    scene::{Scene, Shape},
    windows::Area,
};
use aspis_login::{
    picture::Picture,
    said::{Over, Said},
    texts::{self, Why},
};
use aspis_raster::Color;
use login::{ENTER as SENDS, Rig, State, all_no, opened, says};
use sheet::Sheet;
use stage::{Stage, text};
use world::{ENTER, World};

const GROUND: Color = Color::rgb(0xec, 0xd9, 0x8f);
const LIGHT: Color = Color::rgb(0xff, 0xf8, 0xd8);
const DARK: Color = Color::rgb(0x94, 0x80, 0x3c);
const DEEP: Color = Color::rgb(0x75, 0x63, 0x2a);
const WELL: Color = Color::rgb(0xd9, 0xc4, 0x78);
const BLACK: Color = Color::rgb(0, 0, 0);

const WHOLE: (i32, i32) = (640, 470);
/// Without the logo and the rule.
const LOW: (i32, i32) = (640, 284);
const SIZES: [((i32, i32), i32); 2] = [(WHOLE, 0), (LOW, 186)];

/// The smallest letters, which are 7 wide.
const SEVEN: Letters = Letters::of(12);
/// Where the boxes begin, with the letters that the pad has and with those.
const FONTS: [(Letters, i32); 2] = [(LETTERS, 217), (SEVEN, 184)];

// ---- All that the pad can say ---------------------------------------------

/// Every state and every message, by a name.
fn pictures() -> Vec<(String, Picture)> {
    let mut all = Vec::new();
    let mut sees = |what: String, rig: &Rig| all.push((what, rig.pad.picture()));
    for state in State::ALL {
        sees(format!("{state:?}"), &Rig::at(state));
        let mut rig = Rig::at(state);
        rig.pad.has_started_again();
        sees(format!("{state:?} of a new dm"), &rig);
        if state != State::Windows {
            rig.press();
            sees(format!("{state:?} and F12"), &rig);
        }
    }
    for no in all_no() {
        for state in [
            State::Checking,
            State::CheckingNew,
            State::Setting,
            State::LockedChecking,
        ] {
            let mut rig = Rig::at(state);
            let asked = rig.asked();
            rig.answer(asked, Said::No(no));
            sees(format!("{state:?} {no:?}"), &rig);
            rig.pad.has_started_again();
            sees(format!("{state:?} {no:?} of a new dm"), &rig);
            rig.press();
            sees(format!("{state:?} {no:?} and F12"), &rig);
        }
    }
    let overs = [
        Over::Gone,
        Over::TooOld,
        Over::Replaced,
        Over::Restored,
        Over::NoToken,
    ];
    let whys = [Why::ByHand, Why::Idle, Why::Display];
    for why in whys.into_iter().chain(overs.map(Why::Over)) {
        // With the longest name that anybody is shown by.
        let mut rig = Rig::at(State::Checking);
        let asked = rig.asked();
        let who = aspis_login::said::Opened {
            name: "n".repeat(63),
            ..opened(7, 1)
        };
        rig.answer(asked, says(who)).unwrap();
        rig.calls.clear();
        rig.pad.lock(rig.now, why);
        rig.turn();
        sees(format!("{why:?}"), &rig);
        rig.begin();
        sees(format!("{why:?} and F12"), &rig);
    }
    for (state, typed, enters) in [
        (State::Secret, "\u{e9}", false),
        (State::Name, &*"n".repeat(63), false),
        (State::Name, &*"n".repeat(64), false),
        (State::Secret, &*"x".repeat(128), false),
        (State::LockedSecret, &*"x".repeat(128), false),
        (State::New, &*"x".repeat(128), false),
        (State::Again, &*"x".repeat(128), false),
        (State::Date, "2026-12-30 21:45:59", false),
        (State::Secret, "short", true),
        (State::New, login::CODE, true),
        (State::New, "short", true),
        (State::Again, "x", true),
        (State::Date, "tomorrow", true),
    ] {
        let mut rig = Rig::at(state);
        for c in typed.chars() {
            rig.types(c.encode_utf8(&mut [0; 4]));
        }
        if enters {
            rig.tap(SENDS);
        }
        let long = typed.chars().count();
        sees(format!("{state:?} with {long} letters, {enters}"), &rig);
    }
    for (what, person) in persons() {
        all.push((what.into(), person.picture()));
    }
    all
}

/// dm's own pads.
fn persons() -> Vec<(&'static str, Person)> {
    let mut all = Vec::new();
    for (names, make) in [
        (
            ["trial", "trial, open", "trial, lost"],
            Person::trial as fn() -> _,
        ),
        (["closed", "closed, F12", "closed, lost"], Person::closed),
    ] {
        all.push((names[0], make()));
        let mut person = make();
        person.press(1);
        all.push((names[1], person));
        let mut person = make();
        person.has_started_again();
        all.push((names[2], person));
    }
    for is_open in [false, true] {
        let mut person = Person::trial();
        assert!(person.begin());
        person.shut(2);
        if is_open {
            person.press(2);
        }
        all.push((
            ["a trial's choices", "and open"][usize::from(is_open)],
            person,
        ));
    }
    all
}

/// A login's choices after F12: the whole of dm has to get there.
fn choices(chosen: usize) -> Picture {
    let mut w = World::logged_in(Stage::small(1280, 1024));
    w.f12();
    for _ in 0..chosen {
        w.tap(world::DOWN, 0);
    }
    w.dm.person().picture()
}

// ---- Where it is ------------------------------------------------------------

/// A text on the pad: its cells, and whether it is one of a box.
struct Text {
    cells: Area,
    text: String,
}

fn texts_of(scene: &Scene, letters: &Letters) -> Vec<Text> {
    let texts = scene.elements().iter().filter_map(|e| match &e.shape {
        Shape::Text {
            x, y, text, fill, ..
        } => {
            assert_eq!(*fill, BLACK, "only black can be read on every shade");
            let text = text.as_str().to_string();
            let wide = text.chars().count() as i32 * letters.width;
            Some(Text {
                cells: Area::new(*x, *y - letters.stand, wide, letters.size),
                text,
            })
        }
        _ => None,
    });
    texts.collect()
}

fn grounds(scene: &Scene, color: Color) -> Vec<Area> {
    let all = scene.elements().iter().filter_map(|e| match e.shape {
        Shape::Rect { at, fill } if fill == color => Some(at),
        _ => None,
    });
    all.collect()
}

fn overlap(a: &Area, b: &Area) -> bool {
    a.x < b.right() && b.x < a.right() && a.y < b.below() && b.y < a.below()
}

fn holds(a: &Area, b: &Area) -> bool {
    a.x <= b.x && a.y <= b.y && a.right() >= b.right() && a.below() >= b.below()
}

/// **Every letter has its place, whatever is said:** inside the pad, over no other
/// one and over no edge. A box is in one of its two places or isn't there, and
/// begins and ends where all others do.
#[test]
fn all_that_is_said_has_its_place() {
    let mut all = pictures();
    all.extend((0..3).map(|n| (format!("choice {n}"), choices(n))));
    assert!(all.len() > 500, "{}", all.len());
    for (what, picture) in &all {
        for (letters, left) in &FONTS {
            for (size, up) in SIZES {
                let what = format!("{what}, {} wide, {up} up", letters.width);
                let (scene, cursor) = relief::page(picture, letters, size);
                assert!(scene.is_whole());
                let mut numbers: Vec<_> = scene.elements().iter().map(|e| e.number).collect();
                numbers.sort_unstable();
                numbers.dedup();
                assert_eq!(numbers.len(), scene.elements().len(), "{what}");

                let all = texts_of(&scene, letters);
                let inside = Area::new(4, 4, size.0 - 8, size.1 - 8);
                let boxes = grounds(&scene, WELL);
                let places = [252, 304].map(|y| Area::new(*left, y - up, 576 - left, 34));
                assert_eq!(
                    boxes,
                    places
                        .iter()
                        .zip(&picture.fields)
                        .filter(|(_, field)| field.is_typed)
                        .map(|(place, _)| *place)
                        .collect::<Vec<_>>(),
                    "{what}"
                );
                for (nth, text) in all.iter().enumerate() {
                    let cells = &text.cells;
                    assert!(holds(&inside, cells), "{what}: {cells:?} {}", text.text);
                    // The logo ends at 197, and the rule is at 222 and 223.
                    assert!(up > 0 || cells.y >= 224, "{what}: {}", text.text);
                    for other in &all[nth + 1..] {
                        assert!(!overlap(cells, &other.cells), "{what}: {}", text.text);
                    }
                    for one in &boxes {
                        let well = Area::new(one.x + 4, one.y + 4, one.wide - 8, 26);
                        let is_free = !overlap(one, cells) || holds(&well, cells);
                        assert!(is_free, "{what}: {}", text.text);
                    }
                }
                // Nothing is cut but a name that nobody types.
                let said: Vec<&str> = all.iter().map(|text| &*text.text).collect();
                let lines = picture.lines.iter().map(|line| &**line.text);
                let rest = [picture.keys].into_iter();
                for line in lines
                    .chain(rest)
                    .chain(picture.choices.iter().map(|choice| choice.text))
                    .chain(picture.fields.iter().map(|field| field.label))
                {
                    assert!(line.is_empty() || said.contains(&line), "{what}: {line}");
                }

                // The keys.
                let here = picture.fields.iter().position(|field| field.is_here);
                assert_eq!(cursor.is_some(), here.is_some(), "{what}");
                let marks: Vec<_> = scene
                    .elements()
                    .iter()
                    .filter_map(|e| match e.shape {
                        Shape::Rect { at, fill } if fill == BLACK => Some(at),
                        _ => None,
                    })
                    .collect();
                assert_eq!(marks.len(), if here.is_some() { 4 } else { 0 }, "{what}");
                if let (Some(here), Some(cursor)) = (here, cursor) {
                    let one = places[here];
                    let well = Area::new(one.x + 4, one.y + 4, one.wide - 8, 26);
                    assert!(holds(&well, &cursor), "{what}: {cursor:?}");
                    assert_eq!((cursor.wide, cursor.high), (letters.width, letters.line));
                    assert!(!all.iter().any(|text| overlap(&text.cells, &cursor)));
                    let around = Area::new(one.x + 3, one.y + 3, one.wide - 6, 28);
                    assert!(marks.iter().all(|mark| holds(&around, mark)), "{what}");
                    let corners = marks.iter().fold(marks[0], |a, b| {
                        let (x, y) = (a.x.min(b.x), a.y.min(b.y));
                        let right = a.right().max(b.right());
                        Area::new(x, y, right - x, a.below().max(b.below()) - y)
                    });
                    assert_eq!(corners, around, "{what}");
                }

                // The choice that Enter takes: a plate, and a mark before the words.
                let marks = all.iter().filter(|text| text.text == ">").count();
                assert_eq!(marks, usize::from(!picture.choices.is_empty()), "{what}");
                assert_eq!(grounds(&scene, GROUND).len(), 1 + marks, "{what}");
            }
        }
    }
}

/// **Every text stands where the drawing has it:** the words before the boxes at 64,
/// what is typed 12 behind a box's edge, both on a line 22 below the box's top, and
/// what comes below two boxes 72 below the top of the second.
#[test]
fn the_texts_stand_where_the_drawing_has_them() {
    for (letters, left) in &FONTS {
        let of = |picture: &Picture| -> Vec<(i32, i32, String)> {
            let (scene, _) = relief::page(picture, letters, WHOLE);
            let texts = scene.elements().iter().filter_map(|e| match &e.shape {
                Shape::Text { x, y, text, .. } => Some((*x, *y, text.as_str().into())),
                _ => None,
            });
            texts.collect()
        };
        let is = |all: &[(i32, i32, String)], want: &[(i32, i32, &str)]| {
            let all: Vec<_> = all.iter().map(|(x, y, text)| (*x, *y, &**text)).collect();
            assert_eq!(all, want, "{} wide", letters.width);
        };
        let mut rig = Rig::at(State::Secret);
        rig.types("xyz");
        // The rows below the boxes begin at fixed places, and so taller letters stand
        // one lower there.
        let below = 304 + 72 + letters.stand - LETTERS.stand;
        is(
            &of(&rig.pad.picture()),
            &[
                (64, 252 + 22, "Username:"),
                (left + 12, 252 + 22, login::NAME),
                (64, 304 + 22, "Passphrase:"),
                (left + 12, 304 + 22, "***"),
                (64, below, texts::FIRST_TIME[0]),
                (64, below + letters.line, texts::BOX_KEYS),
                (64, below + 2 * letters.line, texts::FIELD_KEYS),
            ],
        );
        // A name that nobody types stands where it would in a box.
        let locked = of(&Rig::at(State::LockedSecret).pad.picture());
        assert_eq!(locked[1], (left + 12, 252 + 22, login::NAME.into()));
        // Two pages that aren't in the drawing: below one box, and below none.
        let date = of(&Rig::at(State::Date).pad.picture());
        is(
            &date[..2],
            &[
                (64, 274, "Date:"),
                (64, 310 + letters.stand, texts::NO_DATE),
            ],
        );
        let closed = of(&Rig::at(State::Closed).pad.picture());
        is(
            &closed[..1],
            &[(64, 240 + letters.stand, texts::PRESS_TO_LOG_IN)],
        );
    }
}

/// **A click finds the box that is drawn there, to the pixel,** edge and all, and
/// only one that somebody can type in.
#[test]
fn a_click_finds_what_is_drawn() {
    for state in State::ALL {
        let picture = Rig::at(state).pad.picture();
        for (letters, left) in &FONTS {
            for (size, up) in SIZES {
                let (scene, _) = relief::page(&picture, letters, size);
                let wells = grounds(&scene, WELL);
                let typed = picture.fields.iter().filter(|field| field.is_typed);
                assert_eq!(wells.len(), typed.count(), "{state:?}");
                let all = picture.fields.iter().enumerate();
                let typed: Vec<usize> = all
                    .filter(|(_, field)| field.is_typed)
                    .map(|(n, _)| n)
                    .collect();
                let found = |x, y| relief::field_at(&picture, letters, size, (x, y));
                let drawn = |x, y| {
                    let well = wells.iter().position(|well| well.has(x, y));
                    well.map(|n| typed[n])
                };
                for well in &wells {
                    assert_eq!((well.x, well.right(), well.high), (*left, 576, 34));
                    assert!([252 - up, 304 - up].contains(&well.y));
                    let (x, y) = (well.x, well.y);
                    for (x, outside) in [(x, x - 1), (well.right() - 1, well.right())] {
                        for (y, beside) in [(y, y - 1), (well.below() - 1, well.below())] {
                            assert!(found(x, y).is_some());
                            assert_eq!(found(x, y), drawn(x, y));
                            assert_eq!([found(outside, y), found(x, beside)], [None; 2]);
                        }
                    }
                }
                for y in -2..size.1 + 2 {
                    for x in [-1, 0, 64, left - 1, *left, 400, 575, 576, 639, 640] {
                        assert_eq!(found(x, y), drawn(x, y), "{state:?} {x} {y}");
                    }
                }
            }
        }
    }
}

/// A long name and a long passphrase show their end, with the cursor behind it. And
/// of a passphrase no pad shows more than 47 marks, as before.
#[test]
fn a_long_one_stays_in_its_box() {
    for (letters, left) in &FONTS {
        let room = ((576 - left - 24) / letters.width - 1) as usize;
        assert_eq!(room, [51, 36][usize::from(letters.width == 9)]);
        let mut rig = Rig::at(State::Name);
        let name: String = ('a'..='z').cycle().take(63).collect();
        rig.types(&name);
        let (scene, _) = relief::page(&rig.pad.picture(), letters, WHOLE);
        let texts = texts_of(&scene, letters);
        let typed = texts.iter().find(|t| t.cells.x == left + 12).unwrap();
        assert_eq!(typed.text, name[63 - room..]);
        // Of one that is only read the beginning is there, and that it goes on.
        let mut picture = Picture::new();
        picture.known(texts::NAME, &name);
        let (scene, _) = relief::page(&picture, letters, WHOLE);
        let texts = texts_of(&scene, letters);
        let known = texts.iter().find(|t| t.cells.x == left + 12).unwrap();
        let cells = ((576 - left - 12) / letters.width) as usize;
        assert_eq!(known.text, format!("{}…", &name[..cells - 1]));

        let mut most = 0;
        for state in [State::Secret, State::New, State::Again, State::LockedSecret] {
            let mut rig = Rig::at(state);
            for long in 0..=128 {
                let (scene, _) = relief::page(&rig.pad.picture(), letters, WHOLE);
                let texts = texts_of(&scene, letters);
                let marks = |t: &&Text| t.text.starts_with('*');
                let marks = texts.iter().rfind(marks).map_or(0, |t| t.text.len());
                assert!(marks <= room.min(47), "{state:?} {long}: {marks}");
                most = most.max(marks);
                rig.types("x");
            }
        }
        assert_eq!(most, room.min(47));
    }
}

// ---- Light and shade --------------------------------------------------------

/// The four edges of an area, each as wide as this, in the middle of each side:
/// the colors of all rows from the outside to the inside.
fn sides(sheet: &Sheet, at: Area, wide: i32) -> [Vec<Color>; 4] {
    let (x, y) = (at.x + at.wide / 2, at.y + at.high / 2);
    let all = |of: &dyn Fn(i32) -> (i32, i32)| {
        let colors = (0..wide).map(of).map(|(x, y)| sheet.at(x, y));
        colors.collect::<Vec<_>>()
    };
    [
        all(&|n| (x, at.y + n)),
        all(&|n| (at.x + n, y)),
        all(&|n| (x, at.below() - 1 - n)),
        all(&|n| (at.right() - 1 - n, y)),
    ]
}

fn draw(picture: &Picture, size: (i32, i32)) -> Sheet {
    let mut sheet = Sheet::new(size, None);
    sheet.show(&relief::page(picture, &LETTERS, size).0);
    sheet
}

/// **A box is sunk: dark above and on the left, light below and on the right. The
/// pad stands out, and so does the choice:** the other way round.
#[test]
fn light_falls_from_the_upper_left() {
    let sunk = |sheet: &Sheet, at, wide| {
        let [top, left, below, right] = sides(sheet, at, wide);
        for (side, color) in [(top, DEEP), (left, DEEP), (below, LIGHT), (right, LIGHT)] {
            assert_eq!(side, vec![color; wide as usize], "{at:?}");
        }
    };
    let raised = |sheet: &Sheet, at, wide| {
        let [top, left, below, right] = sides(sheet, at, wide);
        for (side, color) in [(top, LIGHT), (left, LIGHT), (below, DARK), (right, DARK)] {
            assert_eq!(side, vec![color; wide as usize], "{at:?}");
        }
    };
    for (size, up) in SIZES {
        let sheet = draw(&Rig::at(State::Name).pad.picture(), size);
        let pad = Area::new(0, 0, size.0, size.1);
        raised(&sheet, pad, 4);
        let boxes = [252, 304].map(|y| Area::new(217, y - up, 359, 34));
        for at in boxes {
            sunk(&sheet, at, 3);
            // Its corners are mitered: along the slant both shades meet.
            let corner = |n: i32| sheet.at(at.right() - 1 - n, at.y);
            assert_eq!(
                [corner(5), sheet.at(at.right() - 1, at.y + 5)],
                [DEEP, LIGHT]
            );
            assert!(![DEEP, LIGHT].contains(&sheet.at(at.right() - 2, at.y + 1)));
        }
        // What has the keys has a thin black line, and the other box hasn't.
        let line = |at: &Area| {
            let inside = |x, y| sheet.at(x, y);
            let (x, y) = (at.x + at.wide / 2, at.y + at.high / 2);
            [
                inside(x, at.y + 3),
                inside(at.x + 3, y),
                inside(x, at.below() - 4),
                inside(at.right() - 4, y),
            ]
        };
        assert_eq!(line(&boxes[0]), [BLACK; 4]);
        assert_eq!(line(&boxes[1]), [WELL; 4]);
        assert_eq!(sheet.at(400, boxes[1].y + 10), WELL);
        assert_eq!(sheet.at(20, 100), GROUND);
        // Where no letters are: on the low pad lines of text are in this height.
        let rule = [sheet.at(590, 222), sheet.at(590, 223)];
        match up {
            0 => assert_eq!(rule, [DARK, LIGHT]),
            _ => assert_eq!(rule, [GROUND; 2]),
        }
    }
    // The first line is at 240, so three more and the gap are above the choices.
    let sheet = draw(&choices(1), WHOLE);
    let plate = |n: i32| Area::new(52, 240 + 4 * 19 + 6 + n * 24, 536, 24);
    raised(&sheet, plate(1), 2);
    for n in [0, 2] {
        let sides = sides(&sheet, plate(n), 2);
        assert!(sides.iter().flatten().all(|c| *c == GROUND), "{n}");
    }
}

/// The logo and the word stand out too: along each of these rows there is light
/// before a face and dark behind it.
#[test]
fn the_logo_stands_out() {
    let sheet = draw(&Rig::at(State::Closed).pad.picture(), WHOLE);
    // The stem of the p, and that of the i, in the file's units, and a row of it.
    for (left, right, row) in [(657 + 830, 657 + 870, 600), (657 + 1298, 657 + 1338, 300)] {
        let at = |x: i32, by: i32| 105 + (x * 430 + 1210) / 2421 + by;
        let y = 36 + (row + 176) * 430 / 2421;
        let from = (at(left, -2), y);
        let row: Vec<_> = (at(left, -4)..at(right, 5))
            .map(|x| sheet.at(x, y))
            .collect();
        assert_eq!(row[0], GROUND);
        assert_eq!(*row.last().unwrap(), GROUND, "{from:?}");
        let first = row.iter().position(|c| *c != GROUND).unwrap();
        let last = row.iter().rposition(|c| *c != GROUND).unwrap();
        let is_light = |c: Color| c.r > GROUND.r && c.b > GROUND.b;
        let is_dark = |c: Color| c.r < GROUND.r && c.b < GROUND.b;
        assert!(is_light(row[first]) && is_light(row[first + 1]), "{row:?}");
        assert!(is_dark(row[last]) && is_dark(row[last - 1]), "{row:?}");
        // Between them is the face, in the pad's own color.
        assert!(row[first + 3..last - 2].contains(&GROUND), "{row:?}");
    }
}

// ---- What it takes ----------------------------------------------------------

/// **Whatever the pad says, it is there in one turn of Display SVG,** which has 4,000
/// units. The dearest page is that for a new passphrase, with both boxes full.
#[test]
fn every_page_is_there_in_one_turn() {
    let mut all = pictures();
    all.extend((0..3).map(|n| (format!("choice {n}"), choices(n))));
    for files in [None, Some(text::shipped())] {
        let which = files
            .as_ref()
            .map_or("the console's letters", |_| "the font's");
        let mut sheet = Sheet::new(WHOLE, files);
        let mut told: Vec<&Picture> = Vec::new();
        let mut most = (0, "");
        for (what, picture) in &all {
            if told.contains(&picture) {
                continue;
            }
            told.push(picture);
            sheet.show(&relief::page(picture, &LETTERS, WHOLE).0);
            most = most.max((sheet.document.work(), what));
        }
        println!("{which}: at most {most:?}");
        assert!(most.0 <= 3_300, "{most:?}");
    }
}

/// The whole pad is there in one turn of Display SVG, which has 4,000 units, and
/// **the logo goes over once:** a letter is as cheap as on the pad before this one,
/// where the first one took 57 octets, and each other one 14 or 15.
#[test]
fn the_logo_goes_over_once() {
    for size in [WHOLE, LOW] {
        let mut sheet = Sheet::new(size, None);
        let mut rig = Rig::at(State::Closed);
        let mut show = |what: &str, picture: &Picture| {
            let took = sheet.show(&relief::page(picture, &LETTERS, size).0);
            let document = &sheet.document;
            println!(
                "{size:?} {what}: {took:?}, {} units and {} elements in all",
                document.work(),
                document.elements()
            );
            assert!(document.work() < 4_000 && took.batches <= 1);
            took
        };
        let first = show("closed", &rig.pad.picture());
        assert!(first.units < 4_000 && first.octets < 24_000);
        rig.begin();
        let fields = show("login", &rig.pad.picture());
        assert!(fields.octets < 2_000);
        rig.types("a");
        let one = show("a letter", &rig.pad.picture());
        assert!(one.octets <= 64 && one.operations <= 6 && one.units <= 4);
        rig.types("d");
        let one = show("another", &rig.pad.picture());
        assert!(one.octets <= 20 && one.operations == 1 && one.units <= 4);
        rig.tap(SENDS);
        let next = show("the next box", &rig.pad.picture());
        assert!(next.octets <= 400 && next.units <= 40);
        rig.types("x");
        show("a mark", &rig.pad.picture());
        rig.types("x");
        let one = show("another", &rig.pad.picture());
        assert!(one.octets <= 20 && one.operations == 1 && one.units <= 4);
        assert_eq!(show("nothing", &rig.pad.picture()).operations, 0);
    }
}

// ---- Small screens ------------------------------------------------------------

/// In the middle of the screen, and never above the bar's lower edge. Where the
/// logo has no room it stays away.
#[test]
fn the_pad_is_in_the_middle_of_every_screen() {
    let at = |wide, high| entry_area(&Sizes::default(), (wide, high));
    assert_eq!(at(1280, 1024), Area::new(320, 277, 640, 470));
    assert_eq!(at(1024, 768), Area::new(192, 149, 640, 470));
    assert_eq!(at(800, 600), Area::new(80, 65, 640, 470));
    assert_eq!(at(640, 480), Area::new(0, 98, 640, 284));
    assert_eq!(at(640, 400), Area::new(0, 58, 640, 284));
    for high in 0..1_200 {
        for wide in [0, 1, 320, 640, 1_920] {
            let pad = at(wide, high);
            assert!(pad.y >= 30 && !pad.is_empty());
            assert!(pad.high <= 1 || pad.below() <= high.max(31), "{high}");
            assert_eq!(pad.high == 470, high >= 500, "{high}");
        }
    }
    // Whatever the size is, there is a scene.
    for size in [(0, 0), (1, 1), (0, 470), (5, 3), (320, 200)] {
        for picture in [Rig::at(State::Name).pad.picture(), choices(0)] {
            relief::page(&picture, &LETTERS, size);
        }
    }
}

/// A login on the smallest screens that anybody has, with all of dm.
#[test]
fn a_low_screen_shows_all_that_is_asked() {
    for (wide, high) in [(640, 480), (800, 600), (1024, 768)] {
        let mut w = World::new(Stage::real(wide, high));
        w.f12();
        w.types("ada");
        w.tap(ENTER, 0);
        let seen = w.seen();
        for text in [texts::NAME, texts::PASSPHRASE, "ada", texts::FIELD_KEYS] {
            assert!(seen.contains(text), "{wide}: {seen}");
        }
        w.check();
    }
}

// ---- For a person to look at --------------------------------------------------

/// Draws every state, and all of a screen, for a person to look at, with the letters
/// of the shipped fonts. `ASPIS_PAD_PICTURES=<folder>` says where they go, and without
/// it they are drawn all the same.
#[test]
fn pictures_to_look_at() {
    let to = std::env::var_os("ASPIS_PAD_PICTURES").map(PathBuf::from);
    let write = |name: &str, pixels: &[u8], wide: i32| {
        if let Some(to) = &to {
            let name = name.replace([' ', ','], "-");
            sheet::write(&to.join(format!("{name}.ppm")), pixels, wide, 1);
        }
    };
    let mut told = Vec::new();
    let mut sheet = Sheet::new(WHOLE, Some(text::shipped()));
    for (what, picture) in pictures()
        .into_iter()
        .chain((0..3).map(|n| (format!("choice {n}"), choices(n))))
    {
        if told.contains(&picture) {
            continue;
        }
        let (scene, cursor) = relief::page(&picture, &LETTERS, WHOLE);
        sheet.show(&scene);
        let mut pixels = sheet.pixels.clone();
        red(&mut pixels, WHOLE.0, cursor);
        write(&what, &pixels, WHOLE.0);
        told.push(picture);
    }
    assert!(told.len() > 60, "{}", told.len());
    // All of dm, on a whole screen.
    for (wide, high) in [(1280, 1024), (1024, 768), (640, 480)] {
        let mut stage = Stage::real(wide, high);
        stage.fonts(text::shipped());
        let mut w = World::new(stage);
        let shot = |what: &str, w: &World| {
            write(&format!("{wide}x{high} {what}"), &w.stage.pixels(), wide);
        };
        shot("closed", &w);
        w.f12();
        w.types("alice");
        shot("name", &w);
        w.tap(ENTER, 0);
        w.types("nineteen letters ab");
        shot("login", &w);
    }
}

/// Display SVG draws the cursor itself, over the picture. It is red.
fn red(pixels: &mut [u8], wide: i32, cursor: Option<Area>) {
    let Some(at) = cursor else { return };
    for y in at.y..at.below() {
        for x in at.x..at.right() {
            let at = ((y * wide + x) * 4) as usize;
            pixels[at..at + 3].copy_from_slice(&[0, 0, 0xff]);
        }
    }
}
