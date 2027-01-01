// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Real documents that are as dear as the limits allow, beside a quiet client
//! and the window manager. How long those wait is counted in rounds and in units
//! of work, never in time.

mod stage;

use std::time::Instant;

use aspis_display_svg::{
    Cursor, Damage, Document, Glass, Kind, MANAGER, Mode, PIXEL, Pictures, Refusal, Size, Svg,
    Turn, Unchanged,
    batch::Sent,
    limits::{
        self as limits_of, CHECKS_BUDGET, CLIENT_BUDGET, CLIENTS_A_ROUND, CLIENTS_BUDGET,
        PAD_BUDGET, PIECE, ROOT_BUDGET, SECOND, STEPS_OF_A_UNIT,
    },
};
use aspis_raster::{Color, Format, PixelRect, Point};
use aspis_svg::{
    Attribute, Batch, Ink, Kind as Shape, List, Op, ROOT, Rule, Segment, Tools, limits,
    work::{LARGEST, copied},
};
use stage::{DM, Letters, Stage, create, insert, line, moved, n, octets, real, rect, set, shows};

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
    dear_by(s, surface, 100);
}

/// The same with so many hundredths of the elements.
fn dear_by(s: &mut Desk, surface: u64, percent: usize) {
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
    let count = (limits::STYLED / limits::RULES * percent / 100) as u32;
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
    letters_among_the_dearest(false);
}

/// The window with the focus goes first, but it has no more of a round than any
/// other. So one that asks for all it can keeps nobody from being seen.
#[test]
fn the_dearest_has_the_focus() {
    letters_among_the_dearest(true);
}

fn letters_among_the_dearest(slow_has_focus: bool) {
    let mut s = desk();
    let mut f = Flood::new(&mut s);
    let quiet = window(&mut s, 1, 400, 40);
    if slow_has_focus {
        s.desk.focus(DM, Some(f.slow)).unwrap();
    }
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

/// The bound of [`a_letter_goes_before_the_other_clients`].
const TURNS: u64 = 6;

/// The window that a person types into goes before the other clients'. However
/// many of them scroll or draw what is dear, a letter is on the screen after at
/// most [`TURNS`] turns: a frame of the root document may be under way, then
/// comes the letter's check, its drawing, and the frame with it. In each of the
/// turns another client may have a check, and a piece of its drawing.
#[test]
fn a_letter_goes_before_the_other_clients() {
    let mut s = desk();
    let mut f = Flood::new(&mut s);
    let more = [21, 22, 23].map(|client| {
        let surface = window(&mut s, client, SCREEN.width, SCREEN.height);
        slowest(&mut s, surface);
        surface
    });
    let typed = window(&mut s, 1, 400, 40);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    let mut ops = vec![];
    let all = [f.slow, f.kept, f.refused].into_iter().chain(more);
    for (i, surface) in all.chain([typed]).enumerate() {
        let y = 50 * i as i32;
        ops.extend(shows(
            1 + i as u32,
            surface,
            PixelRect::sized(0, y, 400, 40),
        ));
    }
    s.change(root, &ops).unwrap();
    s.change(typed, &line(1, 4, 30, "", Color::rgb(0, 200, 0)))
        .unwrap();
    s.desk.focus(DM, Some(typed)).unwrap();
    let mut i = 0u8;
    let mut dear = |s: &mut Desk| {
        i = i.wrapping_add(1);
        for surface in more {
            if !waits(s.answer(surface)) {
                let color = Attribute::Fill(Ink::Color(Color::rgb(9, i, 7)));
                assert!(waits(s.send(surface, &octets(&[set(1, color)]))));
            }
        }
    };
    let rounds = s.studio.rounds();
    until(&mut s, &mut f, |s| {
        dear(s);
        s.studio.rounds() > rounds + 20
    });
    let frames = more.map(|surface| s.desk.describe(surface).unwrap().shown);
    let (mut most, mut most_turns) = (0, 0);
    let words = "abcdefghijklmnopqrstuvwxyz".repeat(2);
    for i in 1..=words.len() {
        let text = &words[..i];
        let letter = octets(&[Op::Text { element: 1, text }]);
        assert!(waits(s.send(typed, &letter)));
        let number = s.desk.describe(typed).unwrap().last_change;
        let mut turns = 0;
        let took = until(&mut s, &mut f, |s| {
            dear(s);
            turns += 1;
            s.desk.describe(typed).unwrap().shown == number
        });
        most = most.max(took.1);
        // The last time it had been seen.
        most_turns = most_turns.max(turns - 1);
        // Somewhere else in the others' turns each time.
        for _ in 0..i % 7 {
            f.ask(&mut s);
            s.turn();
        }
    }
    let check = limits::STYLED as u64 * 2 / STEPS_OF_A_UNIT;
    // Nothing here has a piece as large as the largest.
    let bound = TURNS * (u64::from(PIECE) + check);
    println!("a letter waits for {most_turns} turns and {most} units at the most of {bound}");
    assert!(most_turns <= TURNS, "{most_turns} turns");
    assert!(most <= bound, "{most} of {bound}");
    // And the others go on.
    for (surface, before) in more.into_iter().zip(frames) {
        let shown = s.desk.describe(surface).unwrap().shown;
        assert!(shown > before, "surface {surface} has stopped");
    }
}

/// The window with the focus has nothing to draw, and its batches are as dear to
/// check as one may be, or cost a little less than a client's budget. A round is
/// one turn then, and pays all of that off. Its client sends the next one at
/// once or a turn later, and may ask for a text's width all the time. Whoever
/// else has a change waits for one such check at the most: a quiet client with a
/// letter, and the window manager.
#[test]
fn dear_checks_with_the_focus_keep_nobody_waiting() {
    for (percent, pause, measures) in [
        (100, 0, false),
        (100, 1, true),
        (90, 0, false),
        (90, 0, true),
        (90, 1, false),
        (90, 1, true),
    ] {
        let mut s = desk();
        let dear = window(&mut s, 12, 1024, 700);
        dear_by(&mut s, dear, percent);
        let quiet = window(&mut s, 1, 400, 40);
        let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
        let mut ops = shows(1, dear, all_of(SCREEN));
        ops.extend(shows(2, quiet, PixelRect::sized(0, 0, 400, 40)));
        let small = PixelRect::sized(500, 0, 100, 20);
        ops.extend(rect(9, small, Color::rgb(1, 2, 3)));
        s.change(root, &ops).unwrap();
        s.change(quiet, &line(1, 4, 30, "", Color::rgb(0, 200, 0)))
            .unwrap();
        s.desk.focus(DM, Some(dear)).unwrap();
        s.rest();
        let (mut sent, mut idle, mut asked, mut kept) = (0, 0, 1, 0);
        // The focused client does what it can, and then there is a turn.
        let mut turn = |s: &mut Desk| {
            if !waits(s.answer(dear)) {
                if idle == pause {
                    (idle, sent) = (0, sent + 1);
                    kept += u32::from(s.answer(dear).is_ok());
                    assert!(waits(s.send(dear, &recolor(sent, false))));
                } else {
                    idle += 1;
                }
            }
            if measures {
                let now = s.now;
                let font = aspis_display_svg::Font::INITIAL;
                let width = s.desk.measure(now, dear, asked, font, "abc", None);
                asked += u64::from(width.is_ok());
            }
            s.turn();
        };
        for _ in 0..20 {
            turn(&mut s);
        }
        let (mut most, mut most_work) = (0, 0);
        for i in 1..=40 {
            let words = "x".repeat(i as usize % 20 + 1);
            let letter = octets(&[Op::Text {
                element: 1,
                text: &words,
            }]);
            let moved = octets(&[set(9, Attribute::X(n(500 + i)))]);
            for (surface, batch) in [(quiet, letter), (root, moved)] {
                assert!(waits(s.send(surface, &batch)));
                let before = s.studio.work();
                let mut turns = 0;
                while waits(s.answer(surface)) {
                    turns += 1;
                    assert!(
                        turns < 100,
                        "surface {surface} is never checked: {percent}, {pause}, {measures}"
                    );
                    turn(&mut s);
                }
                most = most.max(turns);
                most_work = most_work.max(s.studio.work() - before);
            }
            // Somewhere else in the other's turns each time.
            for _ in 0..i % 3 {
                turn(&mut s);
            }
        }
        println!("{percent}, {pause}, {measures}: {most} turns, {most_work} units, {kept} kept");
        assert!(kept > 20, "{kept}");
        assert!(most <= 2, "{most} turns");
        assert!(most_work <= DEAREST + 100, "{most_work} of {DEAREST} units");
    }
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

/// Clients whose documents are the slowest, each in a strip of its own, who
/// change them whenever they may.
struct Slow(Vec<u64>);

impl Slow {
    fn new(s: &mut Desk, count: u32, width: u32, height: u32) -> Self {
        let mut all = vec![];
        for client in 0..count {
            let surface = window(s, 100 + client, width, height);
            let work = slowest(s, surface);
            assert!(work > limits::WORK * 9 / 10, "{work}");
            all.push(surface);
        }
        Self(all)
    }

    /// Each in a place of its own, as far as there are some.
    fn shows(&self, s: &Desk) -> Vec<Op<'static>> {
        let each = (0..).zip(&self.0).flat_map(|(i, surface)| {
            let size = s.desk.describe(*surface).unwrap().size;
            let top = 30 * i;
            let (right, bottom) = (size.width as i32, top + size.height as i32);
            shows(
                100 + i as u32,
                *surface,
                PixelRect::new(0, top, right, bottom),
            )
        });
        each.collect()
    }

    fn ask(&self, s: &mut Desk) {
        for surface in &self.0 {
            if !waits(s.answer(*surface)) {
                let n = s.desk.describe(*surface).unwrap().last_change;
                let color = Color::rgb(9, 9, n as u8);
                let ops = octets(&[set(1, Attribute::Fill(Ink::Color(color)))]);
                assert!(waits(s.send(*surface, &ops)));
            }
        }
    }
}

/// With real documents too, whose last piece goes past the budget, a round has
/// a turn for [`CLIENTS_A_ROUND`] clients at least.
#[test]
fn a_quiet_client_waits_for_its_turn_and_no_longer() {
    let mut s = desk();
    let slow = Slow::new(&mut s, 20, 1024, 60);
    let quiet = window(&mut s, 1, 400, 40);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    let mut ops = slow.shows(&s);
    ops.extend(shows(1, quiet, PixelRect::new(0, 700, 400, 740)));
    s.change(root, &ops).unwrap();
    s.change(quiet, &line(1, 4, 30, "", Color::rgb(0, 200, 0)))
        .unwrap();
    let turns = |s: &mut Desk, holds: &dyn Fn(&Desk) -> bool| {
        let rounds = s.studio.rounds();
        for _ in 0..stage::PATIENCE {
            if holds(s) {
                return s.studio.rounds() - rounds;
            }
            slow.ask(s);
            s.turn();
        }
        panic!("it never holds");
    };
    let rounds = s.studio.rounds();
    turns(&mut s, &|s| s.studio.rounds() > rounds + 20);
    let most = slow.0.len().div_ceil(CLIENTS_A_ROUND) as u64 + 1;
    let mut longest = 0;
    for i in 0..30 {
        let text = "x".repeat(i % 30 + 1);
        let typed = octets(&[Op::Text {
            element: 1,
            text: &text,
        }]);
        assert!(waits(s.send(quiet, &typed)));
        let number = s.desk.describe(quiet).unwrap().last_change;
        let took = turns(&mut s, &|s| s.desk.describe(quiet).unwrap().shown == number);
        longest = longest.max(took);
    }
    println!("at most {longest} rounds");
    assert!(longest <= most, "{longest} of {most} rounds");
}

/// The dearest batch that is refused, in units.
const DEAREST: u64 = limits::STYLED as u64 * 2 / STEPS_OF_A_UNIT;

/// Clients who send nothing but the dearest batches, and what their checks took
/// so far, in units.
struct Checks(Vec<u64>);

impl Checks {
    fn new(s: &mut Desk, count: u32) -> Self {
        let all = (0..count).map(|client| {
            let surface = window(s, 100 + client, 1024, 700);
            dearest(s, surface);
            surface
        });
        Self(all.collect())
    }

    fn ask(&self, s: &mut Desk) {
        for surface in &self.0 {
            if !waits(s.answer(*surface)) {
                let n = s.desk.describe(*surface).unwrap().last_change;
                assert!(waits(s.send(*surface, &recolor(n, true))));
            }
        }
    }

    fn took(&self, s: &Desk) -> u64 {
        let steps = |n: &u64| s.studio.document(*n).unwrap().steps();
        self.0.iter().map(steps).sum::<u64>() / STEPS_OF_A_UNIT
    }
}

/// All clients' checks together have a budget, so with many who are dear to
/// check a round is no longer than with two. The console's checks don't wait for
/// it.
#[test]
fn all_checks_together_have_a_budget() {
    let mut s = desk();
    let console = s.desk.make_console(SCREEN).unwrap();
    let all = Checks::new(&mut s, 5);
    // These are drawn, so a round has many turns.
    let slow = Slow::new(&mut s, 4, 700, 700);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    let ops = slow.shows(&s);
    s.change(root, &ops).unwrap();
    s.rest();
    // What they took before the last turn, and in this round.
    let (mut before, mut took) = (all.took(&s), 0);
    let (mut most, mut full, mut at_once) = (0, 0, 0);
    let first = s.studio.rounds();
    for i in 0..1_200 {
        all.ask(&mut s);
        slow.ask(&mut s);
        // Once none of the clients' is checked any more in this round.
        let asks = took >= u64::from(CHECKS_BUDGET) && !waits(s.answer(console));
        if asks {
            let color = Attribute::Color(Color::rgb(i as u8, 2, 3));
            assert!(waits(s.send(console, &octets(&[set(ROOT, color)]))));
        }
        let round = s.studio.rounds();
        s.turn();
        let now = all.took(&s);
        if s.studio.rounds() != round {
            // The turn that begins a round is the round's.
            full += u32::from(took >= u64::from(CHECKS_BUDGET));
            took = 0;
        } else if asks {
            assert_eq!(s.answer(console), Ok(()), "in the next turn");
            at_once += 1;
        }
        took += now - before;
        before = now;
        most = most.max(took);
    }
    let rounds = s.studio.rounds() - first;
    println!("{rounds} rounds, {full} full, {most} units in one, {at_once} of the console's");
    assert!(full > 50 && at_once > 50, "{full} of {rounds}, {at_once}");
    // The last one may take it past the budget.
    let bound = u64::from(CHECKS_BUDGET) + DEAREST + 10;
    assert!(most <= bound, "{most} of {bound}");
}

/// To copy a picture is work as well. A window that is drawn anew is copied
/// once, into the frame: its two pictures are exchanged, and so are the
/// screen's. The copies that the exchanged ones lack then are paid for by the
/// next change that draws less.
#[test]
fn copies_are_work() {
    let mut s = desk();
    let surface = window(&mut s, 1, SCREEN.width, SCREEN.height);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    s.change(root, &shows(1, surface, all_of(SCREEN))).unwrap();
    let color = Color::rgb(1, 2, 3);
    s.change(surface, &rect(1, all_of(SCREEN), color)).unwrap();
    s.rest();
    let once = u64::from(copied(&Damage::of(all_of(SCREEN))));
    let drawn = s.studio.document(surface).unwrap().document().work();
    let before = s.studio.work();
    let color = Attribute::Fill(Ink::Color(Color::rgb(3, 2, 1)));
    s.change(surface, &[set(1, color)]).unwrap();
    s.rest();
    let took = s.studio.work() - before;
    // The document's ground is hidden by the rectangle, and the root's by the
    // window.
    let want = drawn / 2 + once;
    assert!((want..want + 60).contains(&took), "{took}, not {want}");
    // Each of the two pairs is brought up to date once, and not again.
    for (n, lacks) in [2 * once, 0].into_iter().enumerate() {
        let before = s.studio.work();
        let small = PixelRect::sized(5, 5, 4, 4);
        let color = Color::rgb(n as u8, 9, 9);
        if n == 0 {
            s.change(surface, &rect(2, small, color)).unwrap();
        } else {
            let color = Attribute::Fill(Ink::Color(color));
            s.change(surface, &[set(2, color)]).unwrap();
        }
        s.rest();
        let took = s.studio.work() - before;
        assert!((lacks..lacks + 60).contains(&took), "{took}, not {lacks}");
    }
}

/// The kernel's console stays until there is something to show in its place: a
/// frame with a root document that has had a change. None before that counts.
#[test]
fn the_display_is_claimed_for_a_root_document() {
    let tools = Tools::new(real()).unwrap();
    let mut s: Desk = Stage::new(Pictures::new(tools, Format::Bgrx8888), SCREEN);
    s.desk.make_console(SCREEN).unwrap();
    s.rest();
    assert!(!s.studio.front_has_root(), "without one");
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    s.rest();
    assert!(!s.studio.front_has_root(), "with one that is empty");
    let bad = octets(&[Op::Remove { element: 7 }]);
    assert!(waits(s.send(root, &bad)));
    s.rest();
    assert!(!s.studio.front_has_root(), "with one that was refused");
    let ground = octets(&rect(1, all_of(SCREEN), Color::rgb(1, 2, 3)));
    assert!(waits(s.send(root, &ground)));
    for _ in 0..stage::PATIENCE {
        assert!(!s.studio.front_has_root(), "before its frame is whole");
        s.talk();
        if matches!(s.step(), Turn::Frame { .. }) {
            break;
        }
    }
    assert!(s.studio.front_has_root());
}

/// The drawing half's loop as the crate's documentation has it, with a driver
/// that holds its buffer for so many passes.
struct Loop {
    buffer: Buffer,
    holds: u32,
    /// Passes until the buffer is free.
    busy: u32,
    /// The buffer that the driver has holds a frame.
    frame: bool,
    waits: bool,
    /// Where the arrow in it points.
    arrow: Option<(i32, i32)>,
}

impl Loop {
    /// One pass, and how much work it did.
    fn pass(&mut self, s: &mut Desk) -> u64 {
        let before = s.studio.work();
        s.talk();
        s.studio.time(s.now);
        self.busy = self.busy.saturating_sub(1);
        if self.busy == 0 {
            if std::mem::take(&mut self.frame) {
                s.studio.presented();
            }
            let arrow = s.studio.arrow();
            if !s.studio.may_put() {
                s.studio.drop_frame();
                self.waits = false;
            } else if self.waits || s.easel.wants_put(arrow) {
                let changed = s.easel.put(arrow, &mut self.buffer);
                self.arrow = arrow;
                self.frame = std::mem::take(&mut self.waits);
                self.busy = if changed.rects().is_empty() {
                    0
                } else {
                    self.holds
                };
            }
        }
        if matches!(s.studio.turn(&mut s.easel), Turn::Frame { .. }) {
            assert!(!self.waits && !self.frame, "one frame at a time");
            self.waits = true;
        }
        s.hear();
        s.studio.work() - before
    }
}

/// Between two looks at the messages there is one turn, however much there is to
/// draw. So the arrow follows the pointer among the slowest documents, and
/// waits for the driver alone.
#[test]
fn the_arrow_waits_for_one_turn() {
    let mut s = desk();
    let slow = Slow::new(&mut s, 8, 700, 700);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    let ops = slow.shows(&s);
    s.change(root, &ops).unwrap();
    s.rest();
    let most = u64::from(PIECE) + LARGEST + DEAREST + 200;
    for holds in [1, 7] {
        let mut l = Loop {
            buffer: Buffer::new(),
            holds,
            busy: 0,
            frame: false,
            waits: false,
            arrow: None,
        };
        s.easel.again();
        let (mut frames, mut longest) = (0, 0);
        let mut since = None;
        for i in 0..4_000 {
            slow.ask(&mut s);
            if since.is_none() && i % 5 == 0 {
                let at = (i * 7 % 1024, i * 3 % 768);
                s.desk.point(moved(at.0, at.1));
                since = Some((at, 0));
            }
            let work = l.pass(&mut s);
            assert!(work <= most, "{work} units between two looks");
            frames += u32::from(l.waits);
            if let Some((at, passes)) = &mut since {
                *passes += 1;
                if l.arrow == Some(*at) {
                    longest = longest.max(*passes);
                    since = None;
                }
            }
        }
        println!("a buffer is held for {holds}: {longest} passes, {frames} with a frame");
        assert!(frames > 20);
        // It may have come just after the driver got the buffer.
        assert!(longest <= holds + 1, "{longest} passes, {holds}");
    }
}

/// Whoever has the keys moves its text cursor without end, as large as it may be
/// and below a root document that is slow to draw. The frames for that are as
/// few and as small as those for its changes would be.
#[test]
fn a_text_cursor_that_never_rests_costs_little() {
    let mut s = desk();
    let writer = window(&mut s, 1, SCREEN.width, SCREEN.height);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    let mut ops = shows(1, writer, all_of(SCREEN));
    for i in 0..12 {
        ops.extend(rect(10 + i, all_of(SCREEN), Color::rgb(9, 9, 200)));
        let half = aspis_raster::Opacity(0x7fff);
        ops.push(set(10 + i, Attribute::FillOpacity(half)));
    }
    s.change(root, &ops).unwrap();
    s.desk.focus(DM, Some(writer)).unwrap();
    s.rest();
    let side = SCREEN.width * PIXEL as u32;
    // A millisecond goes by in each turn, or none.
    for (passes, most) in [(0, 32), (1_000_000, 2 * 125 + 32)] {
        s.now += 100 * SECOND;
        let (frames, before, start) = (s.frames, s.studio.work(), s.now);
        let mut refused = 0;
        for i in 0..2_000 {
            let cursor = Cursor {
                x: i % 7 * PIXEL,
                y: 0,
                width: side,
                height: side,
            };
            match s.desk.set_cursor(s.now, writer, Some(cursor)) {
                Ok(()) => {}
                Err(Refusal::Later { .. }) => refused += 1,
                Err(e) => panic!("{e:?}"),
            }
            s.now += passes;
            s.talk();
            s.studio.time(s.now);
            s.turn();
        }
        let (frames, units) = (s.frames - frames, s.studio.work() - before);
        let took = s.now - start;
        println!("{took} ns: {frames} frames, {units} units, {refused} refused");
        assert!(refused > 1_000);
        // It is on from the first to the last, so none of them is a blink.
        assert!(
            (most / 2..=most + 1).contains(&frames),
            "{frames} of {most}"
        );
        // The old place and the new one, below twelve rectangles.
        assert!(units <= frames * 120, "{units} units for {frames}");
    }
    // Another place on the same pixels is no other.
    s.now += 100 * SECOND;
    s.rest();
    let frames = s.frames;
    for x in 0..20 {
        let cursor = Cursor {
            x,
            y: 0,
            width: 9 * PIXEL as u32,
            height: 16 * PIXEL as u32,
        };
        s.desk.set_cursor(s.now, writer, Some(cursor)).unwrap();
        s.talk();
        s.studio.time(s.now);
        s.rest();
    }
    assert_eq!(s.frames, frames + 1);
}

/// What the text cursor costs while nobody does anything: two frames in a second and
/// a half, and each draws its rectangle and no more.
///
/// | The block | Units of work for a frame | Octets on the glass |
/// |---|---|---|
/// | A cell of 9 by 19 pixels over a line of text | 1 | 684 |
/// | The largest, 64 by 64, below twelve rectangles as large as the screen that let it through | 24 | 16,384 |
///
/// With the arrow there a blink is the same, as the arrow is drawn when it comes.
#[test]
fn a_blink_costs_little() {
    const CELL: (u32, u32) = (9, 19);
    const MOST: (u32, u32) = (64, 64);
    for ((wide, high), over, most) in [(CELL, 0, 2), (MOST, 12, 30)] {
        let mut s = desk();
        let writer = window(&mut s, 1, SCREEN.width, SCREEN.height);
        let green = Color::rgb(0, 200, 0);
        s.change(writer, &line(1, 4, 16, "what is typed", green))
            .unwrap();
        let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
        let mut ops = shows(1, writer, all_of(SCREEN));
        for i in 0..over {
            ops.extend(rect(10 + i, all_of(SCREEN), Color::rgb(9, 9, 200)));
            let half = aspis_raster::Opacity(0x7fff);
            ops.push(set(10 + i, Attribute::FillOpacity(half)));
        }
        s.change(root, &ops).unwrap();
        s.desk.focus(DM, Some(writer)).unwrap();
        let cursor = Cursor {
            x: 13 * PIXEL,
            y: 2 * PIXEL,
            width: wide * PIXEL as u32,
            height: high * PIXEL as u32,
        };
        s.desk.set_cursor(s.now, writer, Some(cursor)).unwrap();
        let mut glass = Buffer::new();
        s.now += SECOND;
        s.talk();
        let mut next = s.studio.time(s.now);
        s.rest();
        s.easel.put(s.studio.arrow(), &mut glass);
        // Each of a surface's two pictures is brought up to date once.
        for _ in 0..4 {
            s.now = next.expect("it blinks");
            next = s.studio.time(s.now);
            s.rest();
            s.easel.put(None, &mut glass);
        }
        for has_arrow in [false, true] {
            let start = s.now;
            let (mut units, mut octets, frames) = (vec![], vec![], s.frames);
            while s.now < start + 15 * SECOND {
                s.now = next.expect("it blinks").max(s.now);
                if has_arrow {
                    s.desk.point(moved(15, 10));
                    s.talk();
                }
                next = s.studio.time(s.now);
                let before = s.studio.work();
                s.rest();
                let arrow = s.studio.arrow();
                assert_eq!(arrow.is_some(), has_arrow);
                let damage = s.easel.put(arrow, &mut glass);
                units.push(s.studio.work() - before);
                octets.push(damage.rects().iter().map(|r| 4 * r.area()).sum::<u64>());
            }
            let frames = s.frames - frames;
            println!("{wide} by {high}, an arrow {has_arrow}: {frames} frames in 15 s");
            println!("units {units:?}, octets {octets:?}");
            assert_eq!(frames, 20);
            assert!(units.iter().all(|n| *n <= most), "{units:?}");
            let block = u64::from(4 * wide * high);
            // With the first one the arrow comes, which has 10 by 18 pixels.
            let arrow = if has_arrow { 4 * 10 * 18 } else { 0 };
            assert!(octets[0] <= block + arrow, "{octets:?}");
            assert!(octets[1..].iter().all(|n| *n <= block), "{octets:?}");
        }
    }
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

/// What it takes to read a batch, beside the steps that a document counts. Run
/// it by name in the profile user.
#[test]
#[ignore = "a report"]
fn how_long_it_takes_to_read_a_batch() {
    let at = |v| Point::new(n(v), n(-v));
    let points: Vec<_> = (0..8_000).map(|i| at(i % 2_000)).collect();
    let mut path = vec![Segment::Move(at(0))];
    path.extend(points.iter().take(6_500).map(|p| Segment::Line(*p)));
    let text = "a word ".repeat(580);
    let create = |element| Op::Create {
        element,
        kind: Shape::Rect,
    };
    let made: Vec<_> = (0..9_000).map(create).collect();
    let batches = [
        (
            "points",
            vec![set(1, Attribute::Points(List::new(&points)))],
        ),
        ("a path", vec![set(1, Attribute::Path(List::new(&path)))]),
        (
            "texts",
            vec![
                Op::Text {
                    element: 1,
                    text: &text
                };
                16
            ],
        ),
        ("new elements", made),
    ];
    for (what, ops) in batches {
        let batch = octets(&ops);
        assert!((60_000..=limits_of::BATCH).contains(&batch.len()), "{what}");
        let start = Instant::now();
        for _ in 0..100 {
            // As a document does: once to count, once for the length, and once
            // to keep it.
            let read = Sent(&batch).each(&mut |_, op| {
                if let Op::Set { value, .. } = op {
                    let count = || match value {
                        Attribute::Points(v) => v.iter().count(),
                        Attribute::Path(v) => v.iter().count(),
                        _ => 0,
                    };
                    std::hint::black_box((count(), count(), count()));
                }
                Ok(())
            });
            read.unwrap();
        }
        let one = start.elapsed().as_nanos() as f64 / 100.0;
        let octet = one / batch.len() as f64;
        println!("a batch of {what}: {one:.0} ns, {octet:.2} ns for an octet");
    }
}

/// A driver's buffer, whose octets are written as a driver's would be.
struct Buffer {
    octets: Vec<u8>,
    width: usize,
}

impl Buffer {
    fn new() -> Self {
        Self {
            octets: vec![0; 4 * (SCREEN.width * SCREEN.height) as usize],
            width: SCREEN.width as usize,
        }
    }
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
    let mut buffer = Buffer::new();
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
