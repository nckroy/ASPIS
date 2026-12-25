// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Real documents that are as dear as the limits allow, beside a quiet client
//! and the window manager. How long those wait is counted in rounds and in units
//! of work, never in time.

mod stage;

use std::time::Instant;

use aspis_display_svg::{
    Document, Glass, Kind, MANAGER, Mode, Pictures, Refusal, Size, Svg, Turn, Unchanged,
    limits::{
        CHECKS_BUDGET, CLIENT_BUDGET, CLIENTS_BUDGET, PAD_BUDGET, PIECE, ROOT_BUDGET,
        STEPS_OF_A_UNIT,
    },
};
use aspis_raster::{Color, Format, PixelRect};
use aspis_svg::{
    Attribute, Ink, Kind as Shape, List, Op, ROOT, Rule, Tools, limits, work::LARGEST,
};
use stage::{DM, Letters, Stage, create, insert, line, n, octets, real, rect, set, shows};

const SCREEN: Size = Size {
    width: 1024,
    height: 768,
};

type Desk = Stage<Svg<Letters>>;

fn desk() -> Desk {
    let tools = Tools::new(real()).unwrap();
    let mut s = Stage::new(Pictures::new(tools, Format::Bgrx8888), SCREEN);
    s.open();
    s
}

fn window(s: &mut Desk, client: u32, width: u32, height: u32) -> u64 {
    let size = Size { width, height };
    s.make(client, Kind::Window, size).unwrap()
}

fn all_of(size: Size) -> PixelRect {
    PixelRect::sized(0, 0, size.width, size.height)
}

/// Fills a surface with rectangles over all of it, until one more would be too
/// much work, and returns that work.
fn slowest(s: &mut Desk, surface: u64) -> u64 {
    let size = s.desk.describe(surface).unwrap().size;
    for i in 1.. {
        let mut ops = rect(i, all_of(size), Color::rgb(9, 9, 200));
        let half = aspis_raster::Opacity(0x7fff);
        ops.push(set(i, Attribute::FillOpacity(half)));
        if s.change(surface, &ops).is_err() {
            break;
        }
    }
    s.studio.document(surface).unwrap().document().work()
}

/// A document whose every element is held against every rule once more by the
/// smallest batch. Nothing of it is seen.
fn dearest(s: &mut Desk, surface: u64) {
    let classes: Vec<u32> = (0..limits::CLASSES as u32).collect();
    let sets = [Attribute::StrokeWidth(n(2))];
    let rule = Rule {
        kind: None,
        id: None,
        classes: List::new(&classes),
        sets: List::new(&sets),
    };
    let rules = vec![rule; limits::RULES];
    s.change(surface, &[Op::Sheet(List::new(&rules))]).unwrap();
    // One more fits.
    let count = (limits::STYLED / limits::RULES) as u32;
    for from in (1..count).step_by(256) {
        let ops: Vec<_> = (from..count.min(from + 256))
            .flat_map(|h| {
                [
                    create(h, Shape::Rect),
                    set(h, Attribute::Class(List::new(&classes))),
                    insert(h),
                ]
            })
            .collect();
        s.change(surface, &ops).unwrap();
    }
}

/// The batch for it, which changes the color that goes down to all. One that is
/// to be refused also has a shape that is too much to draw, which is seen only
/// when all else is done.
fn recolor(i: u64, refused: bool) -> Vec<u8> {
    let color = Attribute::Color(Color::rgb(i as u8, 1, 2));
    let mut ops = vec![set(ROOT, color)];
    let points = stage::zigzag(5_000, 1_000, 700);
    if refused {
        ops.extend(stage::lines(77_777, &points, Color::rgb(1, 1, 1)));
    }
    octets(&ops)
}

fn waits(answer: Result<(), Refusal>) -> bool {
    matches!(answer, Err(Refusal::Checking))
}

/// A client whose document is the slowest that there may be, one whose batches
/// are the dearest and are kept, and one whose are refused. All of them change
/// theirs as often as they are let.
struct Flood {
    slow: u64,
    kept: u64,
    refused: u64,
    /// How many batches of the second and the third had an answer.
    answered: [u64; 2],
    sent: u64,
}

impl Flood {
    fn new(s: &mut Desk) -> Self {
        let slow = window(s, 11, SCREEN.width, SCREEN.height);
        let work = slowest(s, slow);
        assert!(work > limits::WORK * 9 / 10, "{work}");
        let [kept, refused] = [12, 13].map(|client| window(s, client, 1024, 700));
        dearest(s, kept);
        dearest(s, refused);
        Self {
            slow,
            kept,
            refused,
            answered: [0; 2],
            sent: 0,
        }
    }

    fn surfaces(&self) -> [u64; 3] {
        [self.slow, self.kept, self.refused]
    }

    fn ask(&mut self, s: &mut Desk) {
        self.sent += 1;
        if !waits(s.answer(self.slow)) {
            // All of it is to be drawn again.
            let color = Color::rgb(9, 9, self.sent as u8);
            let ops = octets(&[set(1, Attribute::Fill(Ink::Color(color)))]);
            assert!(waits(s.send(self.slow, &ops)));
        }
        for (i, surface) in [self.kept, self.refused].into_iter().enumerate() {
            let answer = s.answer(surface);
            if waits(answer) {
                continue;
            }
            let was_refused = matches!(answer, Err(Refusal::Unchanged(Unchanged::Over { .. })));
            assert!(self.answered[i] == 0 || was_refused == (i == 1));
            self.answered[i] += 1;
            assert!(waits(s.send(surface, &recolor(self.sent, i == 1))));
        }
    }
}

/// Turns with the flood until this holds: how many rounds and units it took.
fn until(s: &mut Desk, f: &mut Flood, mut holds: impl FnMut(&mut Desk) -> bool) -> (u64, u64) {
    let (rounds, work) = (s.studio.rounds(), s.studio.work());
    for _ in 0..stage::PATIENCE {
        if holds(s) {
            return (s.studio.rounds() - rounds, s.studio.work() - work);
        }
        f.ask(s);
        s.turn();
    }
    panic!("it never holds");
}

/// The most that a round may take: every budget, each with one last piece past
/// it, and the dearest check.
const A_ROUND: u64 = (ROOT_BUDGET + PAD_BUDGET + CLIENTS_BUDGET + CHECKS_BUDGET) as u64
    + 6 * LARGEST
    + limits::STYLED as u64 * 2 / STEPS_OF_A_UNIT;

#[test]
fn a_letter_is_seen_among_the_dearest() {
    let mut s = desk();
    let mut f = Flood::new(&mut s);
    let quiet = window(&mut s, 1, 400, 40);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    let mut ops = shows(1, f.slow, all_of(SCREEN));
    for (i, surface) in [f.kept, f.refused, quiet].into_iter().enumerate() {
        let at = PixelRect::new(0, 50 * i as i32, 400, 50 * i as i32 + 40);
        ops.extend(shows(2 + i as u32, surface, at));
    }
    ops.extend(rect(
        9,
        PixelRect::new(500, 0, 600, 20),
        Color::rgb(1, 2, 3),
    ));
    s.change(root, &ops).unwrap();
    let words = "abcdefghijklmnopqrstuvwxyz";
    s.change(quiet, &line(1, 4, 30, "", Color::rgb(0, 200, 0)))
        .unwrap();
    // They are at it before the quiet ones begin.
    let rounds = s.studio.rounds();
    until(&mut s, &mut f, |s| s.studio.rounds() > rounds + 20);
    let (mut most, mut most_work) = (0, 0);
    for i in 1..=words.len() {
        // A letter more.
        let text = &words[..i];
        let typed = octets(&[Op::Text { element: 1, text }]);
        assert!(waits(s.send(quiet, &typed)));
        let number = s.desk.describe(quiet).unwrap().last_change;
        let took = until(&mut s, &mut f, |s| {
            s.desk.describe(quiet).unwrap().shown == number
        });
        most = most.max(took.0);
        most_work = most_work.max(took.1);
        // The window manager moves something.
        let moved = octets(&[set(9, Attribute::X(n(500 + i as i32)))]);
        assert!(waits(s.send(root, &moved)));
        let number = s.desk.describe(root).unwrap().last_change;
        let took = until(&mut s, &mut f, |s| {
            s.desk.describe(root).unwrap().shown == number
        });
        most = most.max(took.0);
        most_work = most_work.max(took.1);
    }
    println!("at most {most} rounds and {most_work} units");
    // The check may come in the round after the one that goes on, and then
    // the letter is drawn, with the root document in the same round.
    assert!(most <= 3, "{most} rounds");
    assert!(most_work <= 3 * A_ROUND, "{most_work} units");
    assert_eq!(s.desk.describe(quiet).unwrap().overruns, 0);
}

/// Every client pays for what it has checked, kept or refused, as for what it
/// has drawn.
#[test]
fn checks_are_paid_for() {
    let mut s = desk();
    let mut f = Flood::new(&mut s);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    s.change(root, &shows(1, f.slow, all_of(SCREEN))).unwrap();
    let count = |s: &Desk, surface| s.studio.document(surface).unwrap().steps();
    until(&mut s, &mut f, |s| s.studio.rounds() > 20);
    let before = [f.kept, f.refused].map(|surface| count(&s, surface));
    let rounds = s.studio.rounds();
    until(&mut s, &mut f, |s| s.studio.rounds() >= rounds + 200);
    for (surface, before) in [f.kept, f.refused].into_iter().zip(before) {
        let units = (count(&s, surface) - before) / STEPS_OF_A_UNIT;
        let one = limits::STYLED as u64 * 2 / STEPS_OF_A_UNIT;
        let most = 200 * u64::from(CLIENT_BUDGET);
        assert!(units <= most + 2 * one, "{units} of {most}");
        // And it gets most of that.
        assert!(units >= most / 2, "{units} of {most}");
    }
    assert!(f.surfaces().iter().all(|n| s.desk.describe(*n).is_ok()));
}

/// A client whose document is the slowest, and that changes it whenever it is
/// let, is drawn all the same: the change that comes while it is drawn waits.
#[test]
fn a_document_that_always_changes_is_seen() {
    let mut s = desk();
    let mut f = Flood::new(&mut s);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    s.change(root, &shows(1, f.slow, all_of(SCREEN))).unwrap();
    // Its work, with a copy of it, and the root document's.
    let work = s.studio.document(f.slow).unwrap().document().work();
    let rounds = (work + 500).div_ceil(CLIENT_BUDGET.into()) + 2;
    for _ in 0..20 {
        let shown = s.desk.describe(f.slow).unwrap().shown;
        let slow = f.slow;
        let (took, _) = until(&mut s, &mut f, |s| {
            s.desk.describe(slow).unwrap().shown > shown
        });
        assert!(took <= rounds, "{took} of {rounds} rounds");
    }
}

/// No turn is longer than one piece of drawing and one check.
#[test]
fn a_turn_is_short() {
    let mut s = desk();
    let mut f = Flood::new(&mut s);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    s.change(root, &shows(1, f.slow, all_of(SCREEN))).unwrap();
    let check = limits::STYLED as u64 * 2 / STEPS_OF_A_UNIT;
    // A whole picture is copied at once.
    let copy = 200;
    let most = u64::from(PIECE) + LARGEST + check + copy;
    for _ in 0..2_000 {
        f.ask(&mut s);
        let before = s.studio.work();
        s.turn();
        let took = s.studio.work() - before;
        assert!(took <= most, "{took} of {most}");
    }
}

/// However slow the clients are, the first frame after the attention key has
/// nothing of theirs, and comes with the round.
#[test]
fn the_attention_key_hides_the_slowest() {
    let mut s = desk();
    let mut f = Flood::new(&mut s);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    let pad = Size {
        width: 200,
        height: 100,
    };
    let pad = s.make(MANAGER, Kind::Pad, pad).unwrap();
    let mut ops = shows(1, f.slow, all_of(SCREEN));
    ops.extend(shows(2, pad, PixelRect::new(100, 100, 300, 200)));
    s.change(root, &ops).unwrap();
    let green = Color::rgb(0, 200, 0);
    s.change(pad, &rect(1, PixelRect::new(0, 0, 200, 100), green))
        .unwrap();
    let blue = |s: &Desk| {
        let rows = (0..768).flat_map(|y| s.easel.front(y, 0, 1024).as_chunks::<4>().0);
        rows.filter(|[b, _, _, _]| *b != 0).count()
    };
    until(&mut s, &mut f, |s| blue(s) > 700_000);
    let rounds = s.studio.rounds();
    until(&mut s, &mut f, |s| s.studio.rounds() > rounds + 9);
    s.press();
    let frames = s.frames;
    let took = until(&mut s, &mut f, |s| s.frames > frames);
    assert_eq!(blue(&s), 0);
    assert!(took.0 <= 1, "{} rounds", took.0);
    s.desk.focus(DM, Some(pad)).unwrap();
    let took = until(&mut s, &mut f, |s| {
        matches!(s.desk.mode(), aspis_display_svg::Mode::Entry { .. })
    });
    assert!(took.0 <= 2, "{} rounds", took.0);
    assert_eq!(blue(&s), 0);
}

/// What a picture's end leaves on the screen, at once: nothing.
#[test]
fn what_ends_or_shrinks_is_gone() {
    let mut s = desk();
    let size = Size {
        width: 50,
        height: 40,
    };
    let a = window(&mut s, 1, 50, 40);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    s.change(root, &shows(1, a, PixelRect::new(10, 10, 60, 50)))
        .unwrap();
    let red = Color::rgb(255, 0, 0);
    s.change(a, &rect(1, all_of(size), red)).unwrap();
    s.rest();
    let count = |s: &Desk| -> usize {
        let rows = (0..768).flat_map(|y| s.easel.front(y, 0, 1024).as_chunks::<4>().0);
        rows.filter(|p| **p != [0; 4]).count()
    };
    assert_eq!(count(&s), 50 * 40);
    let small = Size {
        width: 20,
        height: 40,
    };
    s.desk.resize(DM, a, small).unwrap();
    s.rest();
    assert_eq!(count(&s), 20 * 40);
    s.desk.close(DM, a).unwrap();
    s.rest();
    assert_eq!(count(&s), 0);
    assert_eq!(s.turn(), Turn::Idle);
    // Its pictures are gone too: the screen's two are left.
    assert_eq!(s.easel.octets(), 2 * 1024 * 768 * 4);
}

/// How many steps of a check are as long as a unit of drawing. Run it by name
/// in the profile user.
#[test]
#[ignore = "a report"]
fn how_long_a_unit_takes() {
    let mut s = desk();
    let f = Flood::new(&mut s);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    s.change(root, &shows(1, f.slow, all_of(SCREEN))).unwrap();
    s.rest();
    for (what, surface, refused) in [("kept", f.kept, false), ("refused", f.refused, true)] {
        let (mut time, mut units) = (0, 0);
        for i in 0..40 {
            assert!(waits(s.send(surface, &recolor(i, refused))));
            s.talk();
            let (start, before) = (Instant::now(), s.studio.work());
            while waits(s.answer(surface)) {
                s.step();
                s.hear();
            }
            time += start.elapsed().as_nanos();
            units += s.studio.work() - before;
        }
        let one = time as f64 / units as f64;
        println!(
            "the dearest batch, {what}: {one:.0} ns for a unit of {STEPS_OF_A_UNIT} steps, {} units",
            units / 40
        );
    }
    let (mut time, mut units) = (0, 0);
    for i in 0..20 {
        let color = Color::rgb(9, 9, i);
        s.change(f.slow, &[set(1, Attribute::Fill(Ink::Color(color)))])
            .unwrap();
        let (start, before) = (Instant::now(), s.studio.work());
        s.rest();
        time += start.elapsed().as_nanos();
        units += s.studio.work() - before;
    }
    let one = time as f64 / units as f64;
    println!(
        "rectangles over all: {one:.0} ns for a unit, {} units",
        units / 20
    );
}

/// A driver's buffer, whose octets are written as a driver's would be.
struct Buffer {
    octets: Vec<u8>,
    width: usize,
}

impl Glass for Buffer {
    fn row(&mut self, x: u32, y: u32, pixels: &[u8]) {
        let at = 4 * (y as usize * self.width + x as usize);
        self.octets[at..at + pixels.len()].copy_from_slice(pixels);
    }
}

/// How long the changes that a person waits for take, from the batch to the
/// buffer, and how much work they are. Run it by name in the profile user.
#[test]
#[ignore = "a report"]
fn how_long_a_change_takes() {
    const REPEATS: u32 = 40;
    let mut s = desk();
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    let text = window(&mut s, 1, SCREEN.width, SCREEN.height);
    s.change(root, &shows(1, text, all_of(SCREEN))).unwrap();
    let paper = rect(1, all_of(SCREEN), Color::rgb(240, 240, 170));
    s.change(text, &paper).unwrap();
    // 48 rows of 128 letters, each 8 by 16 pixels.
    let row = |i: u32, letter: char| (10 + i, letter.to_string().repeat(128));
    for i in 0..48 {
        let (element, words) = row(i, 'm');
        let y = 16 * i as i32 + 12;
        s.change(text, &line(element, 0, y, &words, Color::rgb(0, 0, 0)))
            .unwrap();
    }
    s.rest();
    let mut buffer = Buffer {
        octets: vec![0; 4 * (SCREEN.width * SCREEN.height) as usize],
        width: SCREEN.width as usize,
    };
    s.easel.put(None, &mut buffer);
    let mut report = |s: &mut Desk, what: &str, ops: &dyn Fn(u32) -> Vec<(u32, String)>| {
        let (mut drawn, mut put, mut units, mut pixels) = (0, 0, 0, 0);
        for i in 0..REPEATS {
            let rows = ops(i);
            let ops: Vec<_> = rows
                .iter()
                .map(|(element, text)| Op::Text {
                    element: *element,
                    text,
                })
                .collect();
            let octets = octets(&ops);
            let (start, before) = (Instant::now(), s.studio.work());
            assert!(waits(s.send(text, &octets)));
            s.rest();
            drawn += start.elapsed().as_nanos();
            units += s.studio.work() - before;
            let start = Instant::now();
            let changed = s.easel.put(None, &mut buffer);
            put += start.elapsed().as_nanos();
            pixels += changed.rects().iter().map(|r| r.area()).sum::<u64>();
        }
        let n = u128::from(REPEATS);
        println!(
            "{what}: {} us for the check and the drawing, {} us for the buffer, {} units, {} pixels",
            drawn / n / 1_000,
            put / n / 1_000,
            units / u64::from(REPEATS),
            pixels / u64::from(REPEATS),
        );
    };
    let of = |i: u32| if i.is_multiple_of(2) { 'w' } else { 'm' };
    report(&mut s, "a letter", &|i| {
        let mut one = row(20, 'm');
        one.1.replace_range(60..61, &of(i).to_string());
        vec![one]
    });
    report(&mut s, "a line", &|i| vec![row(20, of(i))]);
    report(&mut s, "a window of 30 rows", &|i| {
        (0..30).map(|r| row(r, of(i))).collect()
    });
    report(&mut s, "a whole screen", &|i| {
        (0..48).map(|r| row(r, of(i))).collect()
    });
    let mut put = 0;
    for i in 0..REPEATS {
        let start = Instant::now();
        s.easel.put(Some((100 + i as i32, 100)), &mut buffer);
        put += start.elapsed().as_nanos();
    }
    println!("the arrow: {} ns for the buffer", put / u128::from(REPEATS));
}

/// Keys go to a pad only while the root document names it. One that lay past the
/// document's edge can be taken away without a pixel that changes, also between
/// the frame that had it and the moment when that is on the screen.
#[test]
fn a_pad_that_the_root_document_names_no_more_gets_no_keys() {
    for stays in [true, false] {
        let tools = Tools::new(real()).unwrap();
        let mut s: Desk = Stage::new(Pictures::new(tools, Format::Bgrx8888), SCREEN);
        let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
        let size = Size {
            width: 20,
            height: 20,
        };
        let pad = s.make(MANAGER, Kind::Pad, size).unwrap();
        let beside = SCREEN.width as i32 + 10;
        let place = PixelRect::new(beside, 0, beside + 20, 20);
        s.change(root, &shows(1, pad, place)).unwrap();
        s.rest();
        s.press();
        s.desk.focus(DM, Some(pad)).unwrap();
        s.talk();
        for _ in 0..stage::PATIENCE {
            if s.whole {
                break;
            }
            s.step();
        }
        assert!(s.whole);
        if !stays {
            let away = octets(&[Op::Remove { element: 1 }]);
            assert_eq!(s.send(root, &away), Err(Refusal::Checking));
            s.talk();
            s.step();
        }
        s.rest();
        let mode = if stays {
            Mode::Entry { pad }
        } else {
            Mode::Waiting { pad }
        };
        assert_eq!(s.desk.mode(), mode);
    }
}
