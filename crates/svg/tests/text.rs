// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where letters stand, with the console's: 7, 11 and 14 pixels wide, 16, 24
//! and 32 high, on a line 12, 18 and 24 below their top.

mod common;

use aspis_raster::{Num, PixelRect};
use aspis_svg::{
    Ask, Attribute, Display, Document, Generic, Handle, Kind, Letters, List, Op, ROOT, Step, Style,
    TextAnchor, Visibility, WhiteSpace, measure,
};
use common::{ANY, SCREEN, create, insert, k, letters::console, made, n, r, set, text, try_keep};

struct Page(Document);

impl Page {
    fn new() -> Self {
        let mut page = Self(Document::new(SCREEN, true));
        page.keep(&made(1, Kind::Text, ROOT));
        page.keep(&[
            set(1, Attribute::X(n(100.0))),
            set(1, Attribute::Y(n(50.0))),
        ]);
        page
    }

    fn keep(&mut self, batch: &[Op<'_>]) {
        try_keep(&mut self.0, batch, ANY, &console()).unwrap();
    }

    fn covers(&self, handle: Handle) -> PixelRect {
        self.0.look(handle).unwrap().drawn.unwrap().covers
    }
}

/// The box of so many letters of the lowest size, the first at `x`.
fn row(x: i32, y: i32, letters: i32) -> PixelRect {
    r(x, y - 12, x + 7 * letters, y + 4)
}

#[test]
fn spaces_are_put_together_and_have_no_width_at_the_ends() {
    let mut page = Page::new();
    let pre = |v| set(1, Attribute::WhiteSpace(v));
    page.keep(&[text(1, "  a \n b  ")]);
    // "a b", and a space that is drawn as nothing but still has its cell.
    assert_eq!(page.covers(1), row(100, 50, 4));
    page.keep(&[pre(WhiteSpace::Pre)]);
    assert_eq!(page.covers(1), row(100, 50, 9));
    page.keep(&[
        pre(WhiteSpace::Normal),
        set(1, Attribute::TextAnchor(TextAnchor::End)),
    ]);
    // Three letters end at 100, and the space comes after that.
    assert_eq!(page.covers(1), row(79, 50, 4));
}

#[test]
fn an_anchor_moves_each_part_as_a_whole() {
    let mut page = Page::new();
    page.keep(&made(2, Kind::Tspan, 1));
    page.keep(&made(3, Kind::Tspan, 1));
    page.keep(&[text(1, "ab"), text(2, "cde"), text(3, "f")]);
    // One after another.
    assert_eq!(page.covers(1), row(100, 50, 2));
    assert_eq!(page.covers(2), row(114, 50, 3));
    assert_eq!(page.covers(3), row(135, 50, 1));
    // Six letters, 42 pixels.
    let middle = set(1, Attribute::TextAnchor(TextAnchor::Middle));
    page.keep(&[middle]);
    assert_eq!(page.covers(1), row(79, 50, 2));
    assert_eq!(page.covers(3), row(114, 50, 1));
    // The second one begins a new part, whose anchor is its own. The third
    // one belongs to it, whatever it says.
    page.keep(&[
        set(2, Attribute::X(n(300.0))),
        set(2, Attribute::Y(n(80.0))),
        set(2, Attribute::TextAnchor(TextAnchor::End)),
        set(3, Attribute::TextAnchor(TextAnchor::Start)),
    ]);
    assert_eq!(page.covers(1), row(93, 50, 2));
    assert_eq!(page.covers(2), row(272, 80, 3));
    assert_eq!(page.covers(3), row(293, 80, 1));
    // `dx` and `dy` only move what comes from there on.
    page.keep(&[
        set(3, Attribute::Dx(n(10.0))),
        set(3, Attribute::Dy(n(-5.0))),
    ]);
    assert_eq!(page.covers(2), row(262, 80, 3));
    assert_eq!(page.covers(3), row(293, 75, 1));
}

#[test]
fn what_is_not_shown_takes_no_place_and_what_is_hidden_does() {
    let mut page = Page::new();
    page.keep(&made(2, Kind::Tspan, 1));
    page.keep(&made(3, Kind::Tspan, 1));
    page.keep(&[text(2, "abc"), text(3, "d")]);
    assert_eq!(page.covers(3), row(121, 50, 1));
    page.keep(&[set(2, Attribute::Visibility(Visibility::Hidden))]);
    assert_eq!(page.covers(2), PixelRect::EMPTY);
    assert_eq!(page.covers(3), row(121, 50, 1));
    page.keep(&[set(2, Attribute::Display(Display::None))]);
    assert_eq!(page.covers(3), row(100, 50, 1));
    // A space before it swallows its own.
    page.keep(&[
        set(2, Attribute::Display(Display::Inline)),
        text(2, "abc "),
        text(3, " d"),
    ]);
    assert_eq!(page.covers(3), row(128, 50, 1));
}

/// The three sizes, and how a transform moves letters without turning them.
#[test]
fn a_size_picks_the_nearest_cells_and_a_transform_moves_places() {
    let mut page = Page::new();
    page.keep(&[text(1, "ab")]);
    let covers = |page: &mut Page, size: f64| {
        page.keep(&[set(1, Attribute::FontSize(n(size)))]);
        page.covers(1)
    };
    let small = row(100, 50, 2);
    let middle = r(100, 32, 122, 56);
    let large = r(100, 26, 128, 58);
    assert_eq!(covers(&mut page, 0.0), small);
    assert_eq!(covers(&mut page, 20.0), small);
    assert_eq!(covers(&mut page, 20.5), middle);
    assert_eq!(covers(&mut page, 28.0), middle);
    assert_eq!(covers(&mut page, 28.5), large);
    assert_eq!(covers(&mut page, 500.0), large);
    let double = [Step::Scale(k(2.0), k(2.0))];
    page.keep(&[
        set(1, Attribute::FontSize(n(16.0))),
        set(1, Attribute::Transform(List::new(&double))),
    ]);
    // At 200 and 214, 100 down, and each as large as before.
    assert_eq!(page.covers(1), r(200, 88, 221, 104));
}

/// A measure and the document agree on how wide a text is.
#[test]
fn a_measure_is_what_the_document_takes() {
    let letters = console();
    let words = "two  words ";
    let ask = |size: f64| Ask::generic(Generic::Mono, n(size), 400);
    let width = measure(&letters, &ask(16.0), words, None).width;
    assert_eq!(width, n(77.0));
    let mut page = Page::new();
    page.keep(&[create(2, Kind::Tspan), insert(2, 1), text(2, "x")]);
    page.keep(&[
        text(1, words),
        set(1, Attribute::WhiteSpace(WhiteSpace::Pre)),
    ]);
    assert_eq!(page.covers(2).x0, 100 + width.raw() / 4096);
    // The place in the line that was clicked at.
    let at = |x: f64| measure(&letters, &ask(16.0), words, Some(n(x))).letter;
    assert_eq!(
        [at(3.0), at(4.0), at(35.0), at(76.0)],
        [0, 1, 5, 11].map(Some)
    );
    let style = &Style::INITIAL;
    assert_eq!(page.0.measure(&letters, style, words, None).width, width);
    let large = ask(32.0);
    let face = letters.face(&large);
    assert_eq!(letters.letter(face, 'a').advance, n(14.0));
    let nothing = measure(&letters, &large, "", None);
    assert_eq!(nothing.width, Num::ZERO);
    // The line is as high as its cell.
    let line = nothing.line;
    assert!(line.monospaced);
    assert_eq!((line.ascent, line.descent), (n(24.0), n(8.0)));
}

/// A text that has no place, since a scale is too large, gets one with another
/// size of the document. Its letters are counted then for the first time.
#[test]
fn a_text_that_gets_its_first_place_by_a_resize() {
    let mut page = Page::new();
    let size = |width| aspis_svg::Size { width, height: 600 };
    let view = aspis_svg::ViewBox {
        x: n(0.0),
        y: n(0.0),
        width: n(1.0),
        height: n(1.0),
    };
    let wide = [Step::Scale(k(100.0), k(1.0))];
    page.keep(&[
        set(ROOT, Attribute::ViewBox(view)),
        set(1, Attribute::X(n(0.0))),
        set(1, Attribute::Y(n(0.0))),
        set(1, Attribute::Transform(List::new(&wide))),
        text(1, "ab"),
    ]);
    assert_eq!(page.0.look(1).unwrap().drawn.unwrap().place, None);
    page.0.resize(size(100), &console());
    // 100 times 100 is 10,000 for each pixel, and the second letter 7 on.
    assert_eq!(page.covers(1), r(0, 238, 70_007, 254));
}
