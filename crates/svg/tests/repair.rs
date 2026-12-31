// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A picture that is repaired again and again is octet for octet the one that
//! a simple model draws from nothing, however the drawing is stopped, dropped
//! and gone on with.

mod common;

use aspis_raster::{PixelRect, Raster};
use aspis_svg::{
    Bound, Document, Glyphs, Letters, Refused, Size, Tools,
    limits::DAMAGE,
    work::{LARGEST, STEPS},
};
use common::{
    ANY, Random,
    change::with_ops,
    draw::{Inked, Pads, Picture, draw},
    letters::{Uneven, console},
    model::Model,
    random, runs,
};

/// How often a run met something.
#[derive(Debug, Default)]
struct Tally {
    done: u64,
    /// Drawings that took more than one call.
    stopped: u64,
    dropped: u64,
    /// Changes of which nothing is seen.
    unseen: u64,
    /// Those that a change came upon.
    overtaken: u64,
    /// Those that drew less than half of the screen, but something.
    small: u64,
    several: u64,
}

/// Whether each pixel lies in one of these.
fn marked(size: Size, rects: &[PixelRect]) -> Vec<bool> {
    let mut marks = vec![false; size.width as usize * size.height as usize];
    for r in rects {
        for y in r.y0..r.y1 {
            let row = y as usize * size.width as usize;
            marks[row + r.x0 as usize..row + r.x1 as usize].fill(true);
        }
    }
    marks
}

fn unchanged_but_there(before: &Picture, after: &Picture, rects: &[PixelRect], when: &str) {
    let marks = marked(before.size, rects);
    let both = before.octets.chunks(4).zip(after.octets.chunks(4));
    for (i, ((a, b), there)) in both.zip(marks).enumerate() {
        assert!(there || a == b, "{when}: pixel {i} is outside of {rects:?}");
    }
}

fn run<L: Glyphs>(
    seed: u64,
    rounds: usize,
    letters: &dyn Letters,
    tools: &mut Tools<L>,
    others: &mut dyn Glyphs,
    tally: &mut Tally,
) {
    let mut r = Random(seed);
    let side = |r: &mut Random| {
        let least = if r.one_in(9) { 1 } else { 60 };
        r.within(least, 400) as u32
    };
    let mut size = Size {
        width: side(&mut r),
        height: side(&mut r),
    };
    let mut raster = Raster::new().unwrap();
    let mut document = Document::new(size, true);
    let mut model = Model::new(size, true);
    // What is drawn on, and what is shown.
    let mut canvas = Picture::new(size);
    let mut glass = Picture::new(size);
    // The work since the drawing began.
    let (mut spent, mut calls) = (0u64, 0u64);
    for round in 0..rounds {
        let when = format!("seed {seed}, round {round}");
        if r.one_in(25) {
            size = Size {
                width: side(&mut r),
                height: side(&mut r),
            };
            document.resize(size, letters);
            model.size = size;
            (canvas, glass) = (Picture::new(size), Picture::new(size));
            (spent, calls) = (0, 0);
        }
        // Mostly what a person does, and now and then anything, which often
        // leaves little to see.
        let changes = if seed % 4 == 3 && r.one_in(6) {
            random::batch(&mut r, &model)
        } else {
            random::touch(&mut r, &model)
        };
        let mut next = model.clone();
        let fine = next.batch(&changes).is_ok();
        let begun = calls > 0;
        with_ops(&changes, |ops| {
            let before = *document.damage();
            let kept = match document.prepare(ops, ANY, letters) {
                Ok(prepared) if !r.one_in(5) => {
                    prepared.keep();
                    true
                }
                Ok(_) => false,
                Err(refused) => {
                    let dear = matches!(
                        refused,
                        Refused::Over {
                            bound: Bound::Work | Bound::Faces,
                            ..
                        }
                    );
                    assert!(dear || !fine, "{when}: {refused:?}");
                    false
                }
            };
            if kept {
                model = next;
                tally.overtaken += u64::from(begun);
                (spent, calls) = (0, 0);
            } else {
                assert_eq!(*document.damage(), before, "{when}");
            }
        });
        // Now and then the next change comes before the end.
        let budget = r.of(&[1, 1, 2, 7, 40, 300, 100_000]);
        let most = if r.one_in(3) {
            r.within(1, 6)
        } else {
            i64::MAX
        };
        let damage = *document.damage();
        assert!(damage.rects().len() <= DAMAGE);
        let before = canvas.clone();
        let mut drops = 0;
        for _ in 0..most {
            let painted = document.paint(tools, &mut Pads, &mut canvas.canvas(), budget);
            spent += u64::from(painted.work);
            calls += 1;
            let bound = budget + LARGEST as u32;
            assert!(painted.work <= bound, "{when}: {} of {bound}", painted.work);
            // Each call may be rounded up by one.
            let bound = document.work() * 5 / 2 + calls;
            assert!(spent <= bound, "{when}: {spent} of {bound}");
            let bound = document.work() * 5 / 2 + 1;
            assert!(calls <= bound, "{when}: {calls} calls, it never ends");
            assert_eq!(document.damaged(), !painted.done, "{when}");
            if !painted.done {
                assert!(painted.drawn.is_empty());
                // Not again and again, or a long one never ends.
                drops += 1;
                if r.one_in(9) && drops < 50 {
                    document.drop_paint();
                    tally.dropped += 1;
                    (spent, calls) = (0, 0);
                }
                continue;
            }
            tally.stopped += u64::from(calls > 1);
            (spent, calls) = (0, 0);
            glass.copy(&canvas, painted.drawn.rects());
            let rects = painted.drawn.rects();
            tally.done += 1;
            tally.several += u64::from(rects.len() > 1);
            let area: u64 = rects.iter().map(PixelRect::area).sum();
            tally.unseen += u64::from(area == 0);
            tally.small += u64::from(area > 0 && area < canvas.all().area() / 2);
            // A few of the rectangles may have become one.
            unchanged_but_there(&before, &canvas, rects, &when);
            let whole = draw(&model, others, &mut raster);
            for (picture, what) in [(&canvas, "canvas"), (&glass, "glass")] {
                let differs = whole.differs(picture);
                assert!(
                    differs.is_none(),
                    "{when}: the {what} differs at {differs:?}, {damage:?}\n{changes:?}"
                );
            }
            break;
        }
    }
}

#[test]
fn a_repaired_picture_is_the_one_from_nothing() {
    assert_eq!(STEPS, 256);
    let mut tally = Tally::default();
    let runs = runs(60);
    let mut inked = Tools::new(Inked::default()).unwrap();
    let mut cells = Tools::new(console()).unwrap();
    for seed in 0..runs {
        if seed % 3 == 0 {
            let (letters, mut others) = (console(), console());
            run(seed, 60, &letters, &mut cells, &mut others, &mut tally);
        } else {
            let mut others = Inked::default();
            run(seed, 60, &Uneven, &mut inked, &mut others, &mut tally);
        }
    }
    println!("{tally:?}");
    let each = |n: u64| n / runs;
    assert!(each(tally.done) > 30, "{tally:?}");
    assert!(each(tally.stopped) > 3, "{tally:?}");
    assert!(each(tally.overtaken) > 1, "{tally:?}");
    assert!(tally.dropped > runs / 2, "{tally:?}");
    assert!(
        each(tally.small) > 3 && each(tally.several) > 2,
        "{tally:?}"
    );
}
