// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the drawing takes, logged for information (C44a): **no number here is
//! checked,** since QEMU's processor is as fast as its host lets it be. The
//! goal for the whole screen of 1024 x 768 from nothing is 0.1 s of processor
//! time.
//!
//! The times are the context's `consumed`, the processor time since it was
//! last read. The kernel adds to it when the thread leaves its core, so the
//! thread sleeps for a moment before each reading. What the sleep and the
//! reading take themselves is measured first, and taken off.

use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use aspis_driver::{Process, say, sleep_ms};
use aspis_raster::{Color, Num};
use aspis_rt::interfaces::sched_context::v1::Calls as _;
use aspis_rt::kernel::SchedContext;
use aspis_rt::time;
use aspis_svg::testing::Scene;
use aspis_svg::{
    Attribute, Document, Handle, Ink, Kind, List, Op, ROOT, Refused, Rule, Size, limits, work,
};
use idl_rt::kernel::Slot;

use crate::HEAP;
use crate::frame::rect;
use crate::picture::Drawing;
use crate::screen::Canvas;

/// How often each thing is measured. The time that counts is the middle one.
const TIMES: usize = 15;
/// Letters that are typed for one measurement.
const LETTERS: usize = 200;
/// A block that is cleared when it is freed.
const BLOCK: usize = 1 << 20;
/// A display server's budgets for one turn, in units: a client's, and that of
/// all clients together.
const BUDGETS: [u32; 2] = [8_000, 40_000];

struct Meter {
    context: SchedContext,
    /// What a measurement takes itself.
    own: u64,
}

impl Meter {
    fn new(p: &Process<'_, '_>) -> Meter {
        let context = SchedContext::from(Slot(p.start.block.self_.main_sc));
        let mut meter = Meter { context, own: 0 };
        let nothing = (0..TIMES).map(|_| meter.time(|| ()).0);
        meter.own = middle(nothing.collect());
        meter
    }

    /// The processor time since this was last called, in nanoseconds.
    fn used(&self) -> u64 {
        sleep_ms(1);
        let counts = self.context.consumed().unwrap_or(0);
        time::to_nanos(counts).unwrap_or(0)
    }

    /// The time that `f` takes.
    fn time<R>(&self, f: impl FnOnce() -> R) -> (u64, R) {
        self.used();
        let r = black_box(f());
        (self.used().saturating_sub(self.own), r)
    }
}

/// The middle one.
fn middle(mut times: Vec<u64>) -> u64 {
    times.sort_unstable();
    times.get(times.len() / 2).copied().unwrap_or(0)
}

/// Microseconds, rounded.
fn us(nanos: u64) -> u64 {
    (nanos + 500) / 1_000
}

/// Measures, and logs each number. Nobody sees what is drawn here.
pub fn report(p: &Process<'_, '_>, drawing: &mut Drawing, canvas: &Canvas) {
    let meter = Meter::new(p);
    let heap = HEAP.inner();
    let (most, frame) = (heap.most(), drawing.frame.octets());
    let document = drawing.document.octets();
    say!(
        p,
        "the heap had {most} octets at its fullest, {frame} of them the picture's, and the \
         document counts {document}"
    );

    // Clearing, by the drop of a large block. The free itself is a few steps.
    let clears = (0..TIMES).map(|_| {
        let block = black_box(vec![1u8; BLOCK]);
        meter.time(|| drop(block)).0
    });
    let clear = middle(clears.collect());
    let (each, own) = (us(clear), us(meter.own));
    say!(
        p,
        "to clear {BLOCK} octets that are freed takes {each} us. A measurement itself takes \
         {own} us, which no number here has"
    );

    // From nothing, and each kind of change.
    let mut scrolled = 2;
    let mut next = |what: usize, i: usize| match what {
        1 => Some(Scene::Typed(i % 2 + 3)),
        2 => Some(Scene::Moved(i as i32 % 9 * 8, 0)),
        3 => {
            scrolled += 1;
            Some(Scene::Scrolled(scrolled))
        }
        _ => None,
    };
    let whats = [
        "the screen",
        "a letter",
        "a moved window",
        "a scrolled line",
    ];
    for (what, name) in whats.iter().enumerate() {
        let (mut changes, mut draws, mut copies) = (Vec::new(), Vec::new(), Vec::new());
        let (mut units, mut pixels, mut freed) = (0, 0, 0);
        for i in 0..TIMES {
            let before = heap.freed();
            let change = match next(what, i) {
                Some(scene) => meter.time(|| drawing.change(scene)).0,
                None => {
                    drawing.document.redraw(drawing.frame.all());
                    0
                }
            };
            let (draw, (drawn, work)) = meter.time(|| drawing.paint(u32::MAX));
            freed = heap.freed() - before;
            let copy = meter.time(|| {
                for part in drawn.rects() {
                    drawing.frame.copy(&rect(part), canvas);
                }
            });
            (units, pixels) = (work, drawn.rects().iter().map(|r| r.area()).sum::<u64>());
            changes.push(change);
            draws.push(draw);
            copies.push(copy.0);
        }
        let longest = us(draws.iter().copied().max().unwrap_or(0));
        let [change, draw, copy] = [changes, draws, copies].map(|times| us(middle(times)));
        let clears = freed as u64 * clear / BLOCK as u64;
        say!(
            p,
            "{name}: the change {change} us, the drawing {draw} us (at most {longest}) for \
             {units} units, the copy of {pixels} pixels {copy} us; to clear the {freed} octets \
             that were freed took {clears} ns of that"
        );
    }

    // One letter is less than a measurement can tell.
    let (time, ()) = meter.time(|| {
        for i in 0..LETTERS {
            drawing.change(Scene::Typed(i % 2 + 3));
            let (drawn, _) = drawing.paint(u32::MAX);
            for part in drawn.rects() {
                drawing.frame.copy(&rect(part), canvas);
            }
        }
    });
    let each = us(time / LETTERS as u64);
    say!(
        p,
        "each of {LETTERS} letters: {each} us for its change, drawing and copy"
    );

    // A unit of work, in documents of one kind of thing each.
    for (name, count, kind) in KINDS {
        let size = drawing.document.size();
        drawing.document = Document::new(size, true);
        let batch = Many { size, count, kind };
        match (drawing.document).prepare(&batch, 4 << 20, drawing.tools.letters()) {
            Ok(prepared) => prepared.keep(),
            Err(e) => panic!("{name}: {e:?}"),
        }
        let mut units = 0;
        let times = (0..TIMES).map(|_| {
            drawing.document.redraw(drawing.frame.all());
            let (time, (_, work)) = meter.time(|| drawing.paint(u32::MAX));
            units = work;
            time
        });
        let time = middle(times.collect());
        let (each, time) = (time / u64::from(units.max(1)), us(time));
        let ms = |units: u32| u64::from(units) * each / 1_000_000;
        let [client, all] = BUDGETS.map(ms);
        let largest = work::LARGEST * each / 1_000_000;
        say!(
            p,
            "{name}: {time} us for {units} units, {each} ns each. {} units are {client} ms, {} \
             are {all} ms, and the largest piece is {largest} ms at most",
            BUDGETS[0],
            BUDGETS[1]
        );
    }

    styles(p, &meter, drawing);
    say!(p, "measured");
}

/// What a batch of one operation takes that has every style worked out again,
/// in one go: another color for the root of a document with as many rules as
/// there can be, each with as many classes, and as many elements as may go with
/// them.
fn styles(p: &Process<'_, '_>, meter: &Meter, drawing: &mut Drawing) {
    const RULES: usize = limits::RULES;
    const ELEMENTS: usize = limits::STYLED / RULES;
    let classes: [u32; limits::CLASSES] = core::array::from_fn(|i| i as u32);
    let sets = [Attribute::StrokeWidth(px(2))];
    let rule = Rule {
        kind: None,
        id: None,
        classes: List::new(&classes),
        sets: List::new(&sets),
    };
    let rules = vec![rule; RULES];
    let mut batch = vec![Op::Sheet(List::new(&rules))];
    for element in 1..=ELEMENTS as Handle {
        let kind = Kind::Rect;
        batch.push(Op::Create { element, kind });
        let value = Attribute::Class(List::new(&classes));
        batch.push(Op::Set { element, value });
        batch.push(Op::Insert {
            element,
            into: ROOT,
            before: None,
        });
    }
    drawing.document = Document::new(drawing.document.size(), true);
    let mut steps = 0;
    let mut change = |batch: &[Op<'_>]| match (drawing.document).prepare(
        batch,
        4 << 20,
        drawing.tools.letters(),
    ) {
        Ok(prepared) => {
            steps = prepared.price().steps;
            prepared.keep();
        }
        Err(e) => panic!("many styles: {e:?}"),
    };
    change(&batch);
    drop(batch);
    let times = (0..TIMES).map(|i| {
        let value = Attribute::Color(Color::rgb(i as u8 + 1, 0, 0));
        let element = ROOT;
        meter.time(|| change(&[Op::Set { element, value }])).0
    });
    let time = us(middle(times.collect()));
    say!(
        p,
        "another color for {ELEMENTS} elements that are held to {RULES} rules: {time} us and \
         {steps} steps"
    );
}

/// What a document is made of to measure a unit.
#[derive(Clone, Copy)]
enum What {
    /// The ground alone.
    Nothing,
    /// As large as the screen, in a color that lets something through.
    Glass,
    /// Lines of the console's letters.
    Lines,
    /// Texts of spaces that are read and not seen.
    Spaces,
    /// As high as the screen.
    Circles,
}

const KINDS: [(&str, u32, What); 5] = [
    ("the ground alone", 0, What::Nothing),
    ("4 screens of glass", 4, What::Glass),
    ("40 lines of 144 letters", 40, What::Lines),
    ("40 texts of 4,094 spaces", 40, What::Spaces),
    ("4 large circles", 4, What::Circles),
];

/// One batch that makes `count` of them.
struct Many {
    size: Size,
    count: u32,
    kind: What,
}

/// Whole pixels. No place here is as far as the numbers' end.
fn px(pixels: u32) -> Num {
    Num::whole(pixels.cast_signed()).unwrap_or(Num::ZERO)
}

impl aspis_svg::Batch for Many {
    fn each(
        &self,
        take: &mut dyn FnMut(u32, Op<'_>) -> Result<(), Refused>,
    ) -> Result<(), Refused> {
        let Size { width, height } = self.size;
        let text = "The letters are the console's, and so on. ".repeat(4);
        let spaces = ["x", &" ".repeat(limits::TEXT_OF_ONE - 2), "x"].concat();
        let mut at = 0;
        let mut op = |op: Op<'_>| {
            at += 1;
            take(at - 1, op)
        };
        for i in 0..self.count {
            let element: Handle = i + 1;
            let mut make = |kind: Kind, values: &[Attribute<'_>]| {
                op(Op::Create { element, kind })?;
                (values.iter()).try_for_each(|&value| op(Op::Set { element, value }))
            };
            match self.kind {
                What::Nothing => {}
                What::Glass => make(
                    Kind::Rect,
                    &[
                        Attribute::Width(px(width)),
                        Attribute::Height(px(height)),
                        Attribute::Fill(Ink::Color(Color::rgba(200, 100, 0, 100))),
                    ],
                )?,
                What::Circles => make(
                    Kind::Circle,
                    &[
                        Attribute::Cx(px(width / 2)),
                        Attribute::Cy(px(height / 2)),
                        Attribute::R(px(height / 2)),
                    ],
                )?,
                What::Lines => {
                    make(Kind::Text, &[Attribute::Y(px(i * 18 + 24))])?;
                    let text = text.get(..144).unwrap_or("");
                    op(Op::Text { element, text })?;
                }
                What::Spaces => {
                    make(Kind::Text, &[Attribute::Y(px(400))])?;
                    let text = &spaces;
                    op(Op::Text { element, text })?;
                }
            }
            op(Op::Insert {
                element,
                into: ROOT,
                before: None,
            })?;
        }
        Ok(())
    }

    fn end(&self) -> u32 {
        self.count
    }
}
