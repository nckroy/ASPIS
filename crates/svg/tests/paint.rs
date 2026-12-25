// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a drawing goes on: its budget, its stops, what it leaves out, and the
//! surfaces of others. That the picture is right is what `repair.rs` holds.

mod common;

use aspis_raster::{Canvas, Color, Paint, PixelRect, Point};
use aspis_svg::{
    Attribute, Document, FontFamily, GROUND, Ink, Kind, List, ROOT, Segment, Size, Surfaces, Tools,
    limits::WORK, work::LARGEST,
};
use common::{
    RED,
    draw::{Inked, Pads, Picture},
    keep,
    letters::Uneven,
    made, n, r, rect, set, text,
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
fn all(
    document: &mut Document,
    tools: &mut Set,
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
