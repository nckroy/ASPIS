// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a drawing goes on: its budget, its stops, what it leaves out, and the
//! surfaces of others. That the picture is right is what `repair.rs` holds.

mod common;

use aspis_raster::{Canvas, Color, Paint, PixelRect, Point};
use aspis_svg::{
    Attribute, Document, FontFamily, GROUND, Glyphs, Handle, Ink, Kind, List, Op, ROOT, Segment,
    Size, Step, Surfaces, TextAnchor, Tools, WhiteSpace,
    limits::{TEXT_OF_ONE, WORK},
    work::LARGEST,
};
use common::{
    ANY, RED, Random,
    draw::{Inked, Pads, Picture},
    keep, letters,
    letters::Uneven,
    made, n, r, rect, runs, set, text, try_keep,
};

type Set = Tools<Inked>;

fn tools() -> Set {
    Tools::new(Inked::default()).unwrap()
}

const SIZE: Size = Size {
    width: 400,
    height: 300,
};

/// Draws until it is done, and tells what each call took.
fn all<L: Glyphs>(
    document: &mut Document,
    tools: &mut Tools<L>,
    surfaces: &mut dyn Surfaces,
    picture: &mut Picture,
    budget: u32,
) -> Vec<u32> {
    let mut took = Vec::new();
    // Every call but the last does a unit at least, and says at most one more.
    let most = document.work() * 5 / 2;
    loop {
        let painted = document.paint(tools, surfaces, &mut picture.canvas(), budget);
        took.push(painted.work);
        let calls = took.len() as u64;
        assert!(calls <= most + 1, "it never ends");
        let sum: u64 = took.iter().map(|&one| u64::from(one)).sum();
        assert!(sum <= most + calls, "{sum} units, and {most} is the most");
        if painted.done {
            assert!(!document.damaged());
            return took;
        }
        assert!(document.damaged() && painted.drawn.is_empty());
        assert!(painted.work >= budget, "it stopped before its time");
    }
}

/// Lines from one side to the other and back, all on the same few rows.
fn to_and_fro(lines: usize, far: f64) -> Vec<Segment> {
    let mut path = vec![Segment::Move(Point::new(n(0.0), n(0.0)))];
    path.extend((0..lines).map(|i| {
        let x = if i % 2 == 0 { far } else { 0.0 };
        Segment::Line(Point::new(n(x), n((i % 19) as f64)))
    }));
    path
}

#[test]
fn an_empty_document_is_the_ground() {
    let mut document = Document::new(SIZE, false);
    let mut picture = Picture::new(SIZE);
    let took = all(&mut document, &mut tools(), &mut (), &mut picture, 1);
    assert_eq!(picture.pixel(0, 0), [GROUND.r, GROUND.g, GROUND.b]);
    let one = picture.pixel(0, 0);
    let ground = picture.octets.chunks(4).all(|p| p[..3] == one);
    assert!(ground);
    let sum: u32 = took.iter().sum();
    let work = document.work();
    assert!(took.len() > 2 && u64::from(sum) <= work + took.len() as u64);
    // There is nothing more to do, and that costs nothing.
    let again = document.paint(&mut tools(), &mut (), &mut picture.canvas(), 1);
    assert_eq!((again.work, again.done), (0, true));
    assert!(again.drawn.is_empty());
    // One without a size is drawn at once.
    let none = Size {
        width: 0,
        height: 0,
    };
    let mut document = Document::new(none, false);
    assert!(!document.damaged());
    let mut octets = [];
    let format = aspis_raster::Format::Bgrx8888;
    let mut canvas = Canvas::new(&mut octets, 0, 0, 0, format).unwrap();
    assert!(document.paint(&mut tools(), &mut (), &mut canvas, 9).done);
}

/// The dearest row that is drawn. One piece takes no more than [`LARGEST`], a
/// call says when it went past its budget, and it never goes past by more.
#[test]
fn the_largest_piece_of_work_is_bounded_and_told() {
    let mut tools = tools();
    let size = Size {
        width: 60,
        height: 40,
    };
    let mut most = 0;
    for lines in [500, 1_000, 2_000, 3_000, 4_000] {
        let path = to_and_fro(lines, 60.0);
        let mut document = Document::new(size, false);
        let mut picture = Picture::new(size);
        let [create, put] = made(1, Kind::Path, ROOT);
        let batch = [create, set(1, Attribute::Path(List::new(&path))), put];
        if common::try_keep(&mut document, &batch[..], usize::MAX, &Uneven).is_err() {
            continue;
        }
        for budget in [1, 100, 1_000, 4_000] {
            document.redraw(picture.all());
            for took in all(&mut document, &mut tools, &mut (), &mut picture, budget) {
                assert!(u64::from(took) <= u64::from(budget) + LARGEST);
                if budget == 1 {
                    most = most.max(took);
                }
            }
        }
    }
    // It is about what it takes, and not a number that nothing comes near.
    let most = u64::from(most);
    assert!((LARGEST / 6..=LARGEST).contains(&most), "{most}");
}

/// A path of the usual kind is drawn in many pieces, though all of it would
/// still be a piece that is allowed. And its pixels are paid for.
#[test]
fn a_shape_is_drawn_a_few_rows_at_a_time() {
    let size = Size {
        width: 400,
        height: 1_200,
    };
    let corners = [(200.0, 0.0), (400.0, 1_200.0), (0.0, 1_200.0)];
    let corners = corners.map(|(x, y)| Point::new(n(x), n(y)));
    let mut document = Document::new(size, false);
    let [create, put] = made(1, Kind::Polygon, ROOT);
    let points = set(1, Attribute::Points(List::new(&corners)));
    let batch = [create, points, set(1, Attribute::Fill(RED)), put];
    let empty = document.work();
    keep(&mut document, &batch);
    let mut picture = Picture::new(size);
    let took = all(&mut document, &mut tools(), &mut (), &mut picture, 1);
    // Half of all pixels, each at 28/256 of a step, and 256 steps a unit.
    let pixels = 400 * 1_200 / 2 * 28 / (256 * 256);
    let sum: u64 = took.iter().map(|&one| u64::from(one)).sum();
    assert!(sum >= pixels, "{sum} units for {pixels} units of pixels");
    let shape = document.work() - empty;
    let largest = took.iter().max().copied().unwrap_or(0);
    assert!(u64::from(largest) * 8 < shape, "{largest} of {shape}");
}

/// Sixteen small changes that all lie in one dear path's box. Each needs all of
/// the path to be looked at, so what is left is drawn as one before long.
#[test]
fn many_small_parts_are_no_dearer_than_the_whole() {
    let size = Size {
        width: 400,
        height: 60,
    };
    // Thousands of lines in a corner, and one to the other corner.
    let mut path = to_and_fro(3_000, 2.0);
    path.push(Segment::Line(Point::new(n(400.0), n(60.0))));
    let mut document = Document::new(size, false);
    let [create, put] = made(1, Kind::Path, ROOT);
    let batch = [create, set(1, Attribute::Path(List::new(&path))), put];
    keep(&mut document, &batch);
    let mut tools = tools();
    let mut picture = Picture::new(size);
    let sum = |took: Vec<u32>| took.iter().sum::<u32>();
    let whole = sum(all(&mut document, &mut tools, &mut (), &mut picture, 1_000));
    document.redraw(r(30, 0, 33, 1));
    let one = sum(all(&mut document, &mut tools, &mut (), &mut picture, 1_000));
    assert!(one * 16 > whole * 4, "{one} of {whole} is no dear part");
    for i in 0..16 {
        let (x, y) = (i % 8 * 49, i / 8 * 40);
        document.redraw(r(x, y, x + 3, y + 1));
    }
    assert_eq!(document.damage().rects().len(), 16);
    // `all` holds the sum to two and a half times the work of the whole.
    let parts = sum(all(&mut document, &mut tools, &mut (), &mut picture, 1));
    assert!(parts < 8 * one, "{parts}, and one takes {one}");
}

/// Only a larger screen can make a path so dear that it isn't drawn.
#[test]
fn a_path_that_takes_too_much_is_left_out() {
    let small = Size {
        width: 12,
        height: 20,
    };
    let path = to_and_fro(4_000, 16_000.0);
    let mut document = Document::new(small, false);
    let [create, put] = made(2, Kind::Path, ROOT);
    let path = [
        create,
        set(2, Attribute::Path(List::new(&path))),
        set(2, Attribute::Fill(RED)),
        put,
    ];
    keep(&mut document, &rect(1, ROOT, 0.0, 0.0, 9.0, 9.0));
    let work = keep(&mut document, &path).work;
    assert!(work <= WORK, "{work}");
    let mut tools = tools();
    let on = |x: f64, y: f64| Point::new(n(x), n(y));
    let mut picture = Picture::new(small);
    all(&mut document, &mut tools, &mut (), &mut picture, 1);
    // A pixel of the path's, below the rectangle.
    let red = |(x, y): &(i32, i32)| picture.pixel(*x, *y) == [255, 0, 0];
    let mut pixels = (10..20).flat_map(|y| (0..12).map(move |x| (x, y)));
    let (x, y) = pixels.find(red).unwrap();
    let there = document.hit(&mut tools, on(x.into(), y.into()));
    assert_eq!(there.map(|hit| hit.element), Some(2));

    let large = Size {
        width: 16_384,
        height: 20,
    };
    document.resize(large, &Uneven);
    assert!(document.work() > WORK);
    let mut picture = Picture::new(large);
    let before = tools.steps();
    let took = all(&mut document, &mut tools, &mut (), &mut picture, 1);
    assert!(took.iter().sum::<u32>() < 200, "{took:?}");
    assert_eq!(tools.steps(), before);
    // The rectangle below it is there, and where both were only that.
    assert_eq!(picture.pixel(5, 5), [0, 0, 0]);
    let there = document.hit(&mut tools, on(5.0, 5.5));
    assert_eq!(there.map(|hit| hit.element), Some(1));
    assert_eq!(document.hit(&mut tools, on(x.into(), y.into())), None);
}

/// What lies outside of the damage and what is hidden below costs next to
/// nothing.
#[test]
fn a_small_change_is_a_little_work() {
    let mut document = Document::new(SIZE, false);
    let mut tools = tools();
    let mut picture = Picture::new(SIZE);
    // A dear one that the window hides, and dear ones beside it.
    let path = to_and_fro(100, 350.0);
    for (element, down) in [(1, 0.0), (2, 200.0)] {
        let [create, put] = made(element, Kind::Path, ROOT);
        let by = [aspis_svg::Step::Translate(n(0.0), n(down))];
        let batch = [
            create,
            set(element, Attribute::Path(List::new(&path))),
            set(element, Attribute::Transform(List::new(&by))),
            put,
        ];
        keep(&mut document, &batch);
    }
    keep(&mut document, &rect(3, ROOT, 0.0, 0.0, 400.0, 150.0));
    keep(&mut document, &[set(3, Attribute::Fill(RED))]);
    let [create, put] = made(4, Kind::Text, ROOT);
    let line = [
        create,
        set(4, Attribute::X(n(50.0))),
        set(4, Attribute::Y(n(100.0))),
        set(4, Attribute::FontFamily(FontFamily::Mono)),
        text(4, "a line"),
        put,
    ];
    keep(&mut document, &line);
    let whole: u32 = all(&mut document, &mut tools, &mut (), &mut picture, 50)
        .iter()
        .sum();
    let steps = tools.steps();
    keep(&mut document, &[text(4, "a line.")]);
    let one: u32 = all(&mut document, &mut tools, &mut (), &mut picture, 50)
        .iter()
        .sum();
    assert_eq!(tools.steps(), steps, "a path was drawn");
    assert!(one <= 3 && whole > 300 * one, "{one} of {whole}");
}

/// A text at a place, moved by a transform.
fn written<'a>(
    element: Handle,
    (x, y): (f64, f64),
    size: f64,
    by: &'a [Step],
    words: &'a str,
) -> Vec<Op<'a>> {
    let [create, put] = made(element, Kind::Text, ROOT);
    vec![
        create,
        set(element, Attribute::X(n(x))),
        set(element, Attribute::Y(n(y))),
        set(element, Attribute::FontSize(n(size))),
        set(element, Attribute::Transform(List::new(by))),
        text(element, words),
        put,
    ]
}

/// Long texts that begin just before the end of the document's numbers, which a
/// transform brings onto the screen. The letters past the end aren't drawn on
/// top of each other at the last place, which would cost a hundred times what
/// was said.
#[test]
fn letters_past_the_numbers_are_not_drawn() {
    let mut document = Document::new(SIZE, false);
    let long = "W".repeat(TEXT_OF_ONE);
    let back = [Step::Translate(n(-524_000.0), n(0.0))];
    let mut tools = Tools::new(letters::console()).unwrap();
    let mut picture = Picture::new(SIZE);
    for element in 1..=64 {
        let batch = written(element, (524_250.0, 200.0), 32.0, &back, &long);
        try_keep(&mut document, &batch[..], ANY, &letters::console()).unwrap();
    }
    // `all` holds the work to what was said.
    all(&mut document, &mut tools, &mut (), &mut picture, 1_000);
    // The last letter within the numbers stands at 524,278, 14 wide.
    let changed = |x: i32| (176..208).any(|y| picture.pixel(x, y) != [0; 3]);
    assert!((0..400).all(|x| !changed(x)), "black on black");
    keep(&mut document, &[set(ROOT, Attribute::Fill(RED))]);
    all(&mut document, &mut tools, &mut (), &mut picture, 1_000);
    let red = |x: i32| (176..208).any(|y| picture.pixel(x, y) != [0; 3]);
    let seen: Vec<_> = (0..400).filter(|&x| red(x)).collect();
    assert_eq!((seen.first(), seen.last()), (Some(&250), Some(&291)));
}

/// Spaces that are put together are read too. So they are paid for, and a
/// drawing can stop among them.
#[test]
fn spaces_that_nobody_sees_are_paid_for() {
    let mut document = Document::new(SIZE, false);
    let words = format!("x{}x", " ".repeat(TEXT_OF_ONE - 2));
    for element in 1..=255 {
        keep(
            &mut document,
            &written(element, (9.0, 200.0), 16.0, &[], &words),
        );
    }
    let mut tools = tools();
    let mut picture = Picture::new(SIZE);
    let took = all(&mut document, &mut tools, &mut (), &mut picture, 1);
    assert!(took.iter().all(|&one| one <= 2), "{took:?}");
    document.redraw(picture.all());
    let whole = all(&mut document, &mut tools, &mut (), &mut picture, 1_000);
    let whole: u32 = whole.iter().sum();
    // A unit for 2,048 octets at the least.
    assert!(whole as usize >= 255 * TEXT_OF_ONE / 2_048, "{whole}");
    // Sixteen small parts, which `all` holds to the work of two and a half
    // whole ones.
    for i in 0..16 {
        document.redraw(r(
            9 + i % 4 * 3,
            190 + i / 4 * 3,
            10 + i % 4 * 3,
            191 + i / 4 * 3,
        ));
    }
    assert_eq!(document.damage().rects().len(), 16);
    let parts = all(&mut document, &mut tools, &mut (), &mut picture, 1_000);
    let parts: u32 = parts.iter().sum();
    assert!(
        parts > whole / 2,
        "{parts} for sixteen, and {whole} for one"
    );
}

/// Any text at any place: what is said is never less than what it takes.
#[test]
fn no_text_takes_more_than_was_said() {
    let mut raw = Tools::new(Inked::default()).unwrap();
    let mut cells = Tools::new(letters::console()).unwrap();
    let mut picture = Picture::new(SIZE);
    let mut s = Random(41);
    let (mut kept, mut far) = (0, 0);
    let runs = runs(1_500);
    for round in 0..runs {
        let past = s.one_in(2);
        let whole = |s: &mut Random, low, high| s.within(low, high) as f64;
        let x = if past {
            whole(&mut s, 523_000, 524_287)
        } else {
            whole(&mut s, -900, 400)
        };
        let y = whole(&mut s, -40, 340);
        let back = if past {
            whole(&mut s, -524_287, -523_000)
        } else {
            0.0
        };
        let factor = |s: &mut Random| {
            let one = s.of(&[1.0, 1.0, 1.0, 0.0, -1.0, 0.25, 3.0]);
            common::k(one)
        };
        let by = [
            Step::Scale(factor(&mut s), factor(&mut s)),
            Step::Rotate(n(s.of(&[0.0, 0.0, 0.0, 90.0, 30.0]))),
            Step::Translate(n(back), n(0.0)),
        ];
        let count = s.of(&[1, 40, 700, 4_096]);
        let some = [s.of(&[' ', 'W', '\u{e9}']), s.of(&[' ', 'a', '\u{20ac}'])];
        let one_in = s.of(&[1, 2, 30]);
        let mut words = String::new();
        while words.len() + 3 <= count.max(3) {
            words.push(some[usize::from(s.one_in(one_in))]);
        }
        let size = s.of(&[1.0, 16.0, 24.0, 32.0, 150.0]);
        let mut batch = written(1, (x, y), size, &by[usize::from(s.one_in(2))..], &words);
        batch.push(set(1, Attribute::TextAnchor(s.of(TextAnchor::ALL))));
        batch.push(set(1, Attribute::WhiteSpace(s.of(WhiteSpace::ALL))));
        let mut document = Document::new(SIZE, false);
        let small = s.one_in(2);
        let done = if small {
            try_keep(&mut document, &batch[..], ANY, &letters::console())
        } else {
            try_keep(&mut document, &batch[..], ANY, &Uneven)
        };
        if done.is_err() {
            continue;
        }
        let mut canvas = picture.canvas();
        let painted = if small {
            document.paint(&mut cells, &mut (), &mut canvas, u32::MAX)
        } else {
            document.paint(&mut raw, &mut (), &mut canvas, u32::MAX)
        };
        let (took, said) = (u64::from(painted.work), document.work());
        assert!(
            painted.done && took <= said,
            "round {round}: {took} of {said}\n{batch:?}"
        );
        kept += 1;
        let seen = document.look(1).unwrap().drawn.unwrap().covers;
        far += u64::from(past && seen.intersect(&picture.all()).area() > 0);
    }
    assert!(
        kept > runs / 2 && far > runs / 20,
        "{kept} and {far} of {runs}"
    );
}

/// A caller who holds changes back while a drawing goes on gets it done,
/// though there is a change for every frame. One who doesn't may never.
#[test]
fn a_change_for_each_frame_does_not_keep_a_drawing_from_its_end() {
    const BUDGET: u32 = 1_000;
    let mut document = Document::new(SIZE, false);
    let mut tools = tools();
    let mut batch = Vec::new();
    let glass = Attribute::Fill(Ink::Color(Color::rgba(9, 90, 200, 9)));
    for element in 1..=60 {
        batch.extend(rect(element, ROOT, 0.0, 0.0, 400.0, 300.0));
        batch.push(set(element, glass));
    }
    batch.extend(rect(99, ROOT, 5.0, 5.0, 1.0, 1.0));
    let work = keep(&mut document, &batch).work;
    assert!(work > 3 * u64::from(BUDGET), "{work}");
    let mut picture = Picture::new(SIZE);
    let most = (work * 5 / 2).div_ceil(BUDGET.into());
    let (mut calls, mut whole) = (0, 0);
    for frame in 0..200u8 {
        // What came in the meantime waits until the drawing is done.
        if !document.drawing() {
            document.redraw(picture.all());
            let color = Attribute::Fill(Ink::Color(Color::rgb(frame, 0, 0)));
            keep(&mut document, &[set(99, color)]);
        }
        calls += 1;
        let painted = document.paint(&mut tools, &mut (), &mut picture.canvas(), BUDGET);
        assert_eq!(document.drawing(), !painted.done);
        if painted.done {
            assert!(calls <= most, "{calls} calls, and {most} is the most");
            (calls, whole) = (0, whole + 1);
        }
    }
    assert!(whole >= 200 / most, "{whole}");
    // A change in the midst of it begins it again.
    document.redraw(picture.all());
    assert!(!(document.paint(&mut tools, &mut (), &mut picture.canvas(), BUDGET)).done);
    assert!(document.drawing());
    keep(&mut document, &[set(99, Attribute::Id(1))]);
    assert!(!document.drawing() && document.damaged());
}

/// Tells what it is asked for.
#[derive(Default)]
struct Told(Vec<(u64, PixelRect, PixelRect)>);

impl Surfaces for Told {
    fn draw(&mut self, shown: &aspis_svg::Placed, canvas: &mut Canvas<'_>) {
        self.0.push((shown.surface, shown.covers, canvas.clip()));
        let color = Color::rgb(0, shown.surface as u8, 0);
        canvas.fill_rect(canvas.area(), &Paint::new(color));
    }
}

#[test]
fn a_surface_is_drawn_at_its_place_in_the_order() {
    let mut document = Document::new(SIZE, true);
    let mut tools = tools();
    let mut picture = Picture::new(SIZE);
    let surface = |element, x, y, number| {
        let mut batch = rect(element, ROOT, x, y, 200.0, 150.0).to_vec();
        batch[0] = common::create(element, Kind::Surface);
        batch.push(set(element, Attribute::Surface(number)));
        batch
    };
    // One surface, a frame over a part of it, and another over both.
    keep(&mut document, &surface(1, 10.0, 10.0, 71));
    let mut frame = rect(2, ROOT, 100.0, 50.0, 200.0, 150.0).to_vec();
    frame.push(set(2, Attribute::Fill(RED)));
    keep(&mut document, &frame);
    keep(&mut document, &surface(3, 150.0, 100.0, 72));
    let mut told = Told::default();
    all(&mut document, &mut tools, &mut told, &mut picture, 1);
    assert_eq!(picture.pixel(20, 20), [0, 71, 0]);
    assert_eq!(picture.pixel(120, 60), [255, 0, 0]);
    assert_eq!(picture.pixel(160, 110), [0, 72, 0]);
    // Each pixel once, in pieces, the lower surface first.
    for (number, covers) in [(71, r(10, 10, 210, 160)), (72, r(150, 100, 350, 250))] {
        let parts = told.0.iter().filter(|(one, ..)| *one == number);
        let area: u64 = parts
            .map(|(_, all, part)| {
                assert_eq!(*all, covers);
                assert!(covers.contains(part));
                part.area()
            })
            .sum();
        assert_eq!(area, covers.area());
    }
    assert!(told.0.len() > 2 && told.0.is_sorted_by_key(|(number, ..)| *number));
    // As `placed` tells of them.
    let mut placed = Vec::new();
    document.placed(&mut |one| placed.push((one.element, one.surface, one.covers)));
    assert_eq!(
        placed,
        [(1, 71, r(10, 10, 210, 160)), (3, 72, r(150, 100, 350, 250))]
    );
    // One has another picture, and only there. What it hides isn't asked for,
    // and neither is a surface below a frame.
    let mut told = Told::default();
    document.redraw(r(110, 60, 140, 90));
    all(&mut document, &mut tools, &mut told, &mut picture, 99);
    assert!(told.0.is_empty(), "{:?}", told.0);
    document.redraw(r(300, 200, 330, 210));
    all(&mut document, &mut tools, &mut told, &mut picture, 99);
    let part = (72, r(150, 100, 350, 250), r(300, 200, 330, 210));
    assert_eq!(told.0, [part]);
}

/// A change in the midst of a drawing: the old damage is still there, with the
/// new. One that is taken back is no change, and the drawing goes on.
#[test]
fn a_change_drops_the_drawing_and_keeps_its_damage() {
    let mut tools = tools();
    let mut took = |then: &dyn Fn(&mut Document)| {
        let mut document = Document::new(SIZE, true);
        let mut picture = Picture::new(SIZE);
        all(&mut document, &mut tools, &mut Pads, &mut picture, 1);
        keep(&mut document, &rect(1, ROOT, 0.0, 0.0, 300.0, 290.0));
        let red = Ink::Color(Color::rgba(255, 0, 0, 200));
        keep(&mut document, &[set(1, Attribute::Fill(red))]);
        for _ in 0..20 {
            let begun = document.paint(&mut tools, &mut Pads, &mut picture.canvas(), 1);
            assert!(!begun.done);
        }
        then(&mut document);
        all(&mut document, &mut tools, &mut Pads, &mut picture, 1).len()
    };
    let rest = took(&|_| {});
    let taken_back = took(&|document| {
        let batch = [set(1, Attribute::X(n(50.0)))];
        drop(document.prepare(&batch[..], usize::MAX, &Uneven).unwrap());
    });
    assert_eq!(taken_back, rest);
    let dropped = took(&|document| document.drop_paint());
    assert!((rest + 19..=rest + 21).contains(&dropped));
    let changed = took(&|document| {
        keep(document, &rect(2, ROOT, 350.0, 5.0, 5.0, 5.0));
        let rects = [r(0, 0, 300, 290), r(350, 5, 355, 10)];
        assert_eq!(document.damage().rects(), rects);
    });
    assert!(changed >= dropped, "{changed} {dropped}");
    let asked = took(&|document| document.redraw(r(1, 1, 2, 2)));
    assert_eq!(asked, dropped);
}
