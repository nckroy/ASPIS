// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which pixels a batch asks to be drawn again. That they are enough is what
//! `repair.rs` holds. These say that they are few.

mod common;

use aspis_raster::PixelRect;
use aspis_svg::{
    Attribute, Display, Document, Kind, Op, ROOT, Step, TextAnchor, Tools, Visibility,
};
use common::{
    ANY, RED, SCREEN, before,
    draw::{Pads, Picture},
    insert,
    letters::console,
    made, n, r, rect, remove, set, text, try_keep,
};

/// A document in which all is drawn, and what a batch leaves to draw.
struct Glass {
    document: Document,
    tools: Tools<aspis_svg::Console<'static>>,
    picture: Picture,
}

impl Glass {
    fn new() -> Self {
        let mut glass = Self {
            document: Document::new(SCREEN, true),
            tools: Tools::new(console()).unwrap(),
            picture: Picture::new(SCREEN),
        };
        assert_eq!(glass.document.damage().rects(), [glass.picture.all()]);
        glass.draw();
        glass
    }

    fn draw(&mut self) -> aspis_svg::Painted {
        let mut canvas = self.picture.canvas();
        let all = (self.document).paint(&mut self.tools, &mut Pads, &mut canvas, u32::MAX);
        assert!(all.done && !self.document.damaged());
        all
    }

    /// Does a batch, draws what it changed, and tells which pixels that was.
    fn after(&mut self, batch: &[Op<'_>]) -> Vec<PixelRect> {
        try_keep(&mut self.document, batch, ANY, &console()).unwrap();
        let damage = *self.document.damage();
        // Some of them may be drawn as one.
        let drawn = self.draw().drawn;
        for rect in damage.rects() {
            assert!(drawn.rects().iter().any(|r| r.contains(rect)), "{rect:?}");
        }
        damage.rects().to_vec()
    }
}

/// A line of text whose letters are 7 pixels wide, from 12 above its line to 4
/// below it.
fn line(glass: &mut Glass, x: f64, words: &str) -> Vec<PixelRect> {
    let [create, put] = made(9, Kind::Text, ROOT);
    let at = [
        set(9, Attribute::X(n(x))),
        set(9, Attribute::Y(n(112.0))),
        text(9, words),
    ];
    glass.after(&[create, at[0], at[1], at[2], put])
}

#[test]
fn a_typed_letter_asks_for_itself_alone() {
    let mut glass = Glass::new();
    assert_eq!(line(&mut glass, 50.0, "abc"), [r(50, 100, 71, 116)]);
    assert_eq!(glass.after(&[text(9, "abcd")]), [r(71, 100, 78, 116)]);
    // One that leaves, and one in the middle, which moves those after it.
    assert_eq!(glass.after(&[text(9, "abc")]), [r(71, 100, 78, 116)]);
    assert_eq!(glass.after(&[text(9, "axbc")]), [r(57, 100, 78, 116)]);
    assert_eq!(glass.after(&[text(9, "aybc")]), [r(57, 100, 78, 116)]);
    // The same text again, and a space that isn't kept.
    assert_eq!(glass.after(&[text(9, "aybc")]), []);
    // Twice in one batch: from the first that ever differed.
    let twice = [text(9, "ay"), text(9, "aybcd")];
    assert_eq!(glass.after(&twice), [r(64, 100, 85, 116)]);
}

#[test]
fn a_text_that_ends_or_has_its_middle_somewhere_moves_as_a_whole() {
    for (anchor, whole) in [
        (TextAnchor::End, r(372, 100, 400, 116)),
        (TextAnchor::Middle, r(386, 100, 414, 116)),
    ] {
        let mut glass = Glass::new();
        glass.after(&[set(ROOT, Attribute::TextAnchor(anchor))]);
        line(&mut glass, 400.0, "abc");
        // The box of the longer one holds the other.
        let after = glass.after(&[text(9, "abcd")]);
        let all = after.iter().fold(PixelRect::EMPTY, |all, r| all.union(r));
        assert_eq!(all, whole, "{anchor:?}");
    }
    // A tspan behind it is moved by what it says.
    let mut glass = Glass::new();
    line(&mut glass, 50.0, "abc");
    let [create, put] = made(10, Kind::Tspan, 9);
    glass.after(&[create, text(10, "def"), put]);
    assert_eq!(glass.after(&[text(10, "deg")]), [r(85, 100, 92, 116)]);
    assert_eq!(glass.after(&[text(9, "abcc")]), [r(71, 100, 99, 116)]);
}

#[test]
fn a_shape_asks_for_where_it_was_and_where_it_is() {
    let mut glass = Glass::new();
    let new = glass.after(&rect(1, ROOT, 10.0, 20.0, 30.0, 40.0));
    assert_eq!(new, [r(10, 20, 40, 60)]);
    let both = glass.after(&[set(1, Attribute::X(n(400.0)))]);
    assert_eq!(both, [r(10, 20, 40, 60), r(400, 20, 430, 60)]);
    let there = [r(400, 20, 430, 60)];
    assert_eq!(glass.after(&[set(1, Attribute::Fill(RED))]), there);
    let hide = [set(1, Attribute::Visibility(Visibility::Hidden))];
    assert_eq!(glass.after(&hide), there);
    // Nothing is seen of what changes on it now.
    assert_eq!(glass.after(&[set(1, Attribute::X(n(9.0)))]), []);
    let show = [set(1, Attribute::Visibility(Visibility::Visible))];
    assert_eq!(glass.after(&show), [r(9, 20, 39, 60)]);
    // Only what lies on the screen.
    let out = glass.after(&[set(1, Attribute::X(n(790.0)))]);
    assert_eq!(out, [r(9, 20, 39, 60), r(790, 20, 800, 60)]);
    assert_eq!(glass.after(&[remove(1)]), [r(790, 20, 800, 60)]);
}

#[test]
fn a_group_asks_for_all_that_lies_in_it() {
    let mut glass = Glass::new();
    let [create, put] = made(1, Kind::Group, ROOT);
    let one = rect(2, 1, 0.0, 0.0, 10.0, 10.0);
    let two = rect(3, 1, 100.0, 100.0, 10.0, 10.0);
    glass.after(&[&[create, put][..], &one, &two].concat());
    let away = [Step::Translate(n(300.0), n(0.0))];
    let moved = glass.after(&[set(1, Attribute::Transform(aspis_svg::List::new(&away)))]);
    assert_eq!(
        moved,
        [
            r(0, 0, 10, 10),
            r(300, 0, 310, 10),
            r(100, 100, 110, 110),
            r(400, 100, 410, 110)
        ]
    );
    let both = r(300, 0, 410, 110);
    let gone = glass.after(&[set(1, Attribute::Display(Display::None))]);
    assert_eq!(gone, [r(300, 0, 310, 10), r(400, 100, 410, 110)]);
    glass.after(&[set(1, Attribute::Display(Display::Inline))]);
    // One that goes before its neighbors asks for its whole box.
    glass.after(&rect(4, ROOT, 305.0, 0.0, 10.0, 10.0));
    assert_eq!(glass.after(&[before(4, ROOT, 1)]), [r(305, 0, 315, 10)]);
    let last = glass.after(&[insert(1, ROOT)]);
    let all = last.iter().fold(PixelRect::EMPTY, |all, r| all.union(r));
    assert_eq!(all, both);
}

#[test]
fn what_is_taken_back_and_what_is_not_seen_ask_for_nothing() {
    let mut glass = Glass::new();
    glass.after(&rect(1, ROOT, 10.0, 20.0, 30.0, 40.0));
    line(&mut glass, 50.0, "abc");
    let batch = [
        set(1, Attribute::X(n(400.0))),
        text(9, "xbc"),
        remove(1),
        set(9, Attribute::FontSize(n(32.0))),
    ];
    let letters = console();
    let done = glass.document.prepare(&batch[..], ANY, &letters);
    drop(done.unwrap());
    assert!(!glass.document.damaged());
    // And nothing of it is remembered.
    assert_eq!(glass.after(&[text(9, "abd")]), [r(64, 100, 71, 116)]);
    // One that lies nowhere yet.
    let [create, put] = made(2, Kind::Circle, ROOT);
    let round = [
        set(2, Attribute::R(n(5.0))),
        set(2, Attribute::Cx(n(50.0))),
        set(2, Attribute::Cy(n(50.0))),
    ];
    assert_eq!(glass.after(&[create, round[0], round[1], round[2]]), []);
    assert_eq!(glass.after(&[put]), [r(45, 45, 55, 55)]);
}

#[test]
fn there_are_sixteen_rectangles_at_the_most() {
    let mut glass = Glass::new();
    let many: Vec<_> = (0..40)
        .flat_map(|i| {
            rect(
                i + 1,
                ROOT,
                f64::from(i) * 20.0,
                f64::from(i) * 14.0,
                5.0,
                5.0,
            )
        })
        .collect();
    let some = glass.after(&many);
    assert_eq!(some.len(), 16);
    for i in 0..40 {
        let one = r(i * 20, i * 14, i * 20 + 5, i * 14 + 5);
        assert!(some.iter().any(|r| r.contains(&one)), "{i} of {some:?}");
    }
    let area: u64 = some.iter().map(PixelRect::area).sum();
    assert!(area < 20_000, "{area}");
}

#[test]
fn a_resize_and_who_shows_a_surface_can_ask_too() {
    let mut glass = Glass::new();
    glass.document.redraw(r(700, 500, 900, 520));
    assert_eq!(glass.document.damage().rects(), [r(700, 500, 800, 520)]);
    glass.document.redraw(r(900, 0, 910, 9));
    glass.document.redraw(PixelRect::EMPTY);
    assert_eq!(glass.document.damage().rects().len(), 1);
    glass.document.resize(SCREEN, &console());
    assert_eq!(glass.document.damage().rects(), [glass.picture.all()]);
}
