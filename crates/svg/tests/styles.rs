// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Styles as they come from the sheet, from attributes and from above, and
//! that a change reaches just those whom it is for.

mod common;

use aspis_raster::Color;
use aspis_svg::{
    Attribute, Display, Document, Handle, Ink, Kind, List, Name, Op, ROOT, Rule, Style, ViewBox,
};
use common::{RED, SCREEN, keep, letters::Uneven, made, n, r, rect, set};

const GREEN: Ink = Ink::Color(Color::rgb(0, 255, 0));
const BLUE: Ink = Ink::Color(Color::rgb(0, 0, 255));

/// A group 1 with the rectangles 2 and 3, and a rectangle 4 beside it.
fn page() -> Document {
    let mut document = Document::new(SCREEN, true);
    keep(&mut document, &made(1, Kind::Group, ROOT));
    for (handle, into) in [(2, 1), (3, 1), (4, ROOT)] {
        keep(&mut document, &rect(handle, into, 0.0, 0.0, 8.0, 8.0));
    }
    document
}

fn style(document: &Document, handle: Handle) -> Style {
    document.look(handle).unwrap().drawn.unwrap().style
}

fn fills(document: &Document) -> [Ink; 4] {
    [1, 2, 3, 4].map(|handle| style(document, handle).fill)
}

const BLACK: Ink = Style::INITIAL.fill;

#[test]
fn a_rule_is_above_an_attribute_and_that_above_what_the_parent_has() {
    let mut document = page();
    keep(&mut document, &[set(1, Attribute::Fill(RED))]);
    assert_eq!(fills(&document), [RED, RED, RED, BLACK]);
    keep(&mut document, &[set(2, Attribute::Fill(GREEN))]);
    assert_eq!(fills(&document), [RED, GREEN, RED, BLACK]);
    let sets = [Attribute::Fill(BLUE)];
    let rule = |kind, id, classes| Rule {
        kind,
        id,
        classes,
        sets: List::new(&sets),
    };
    let classes = [7];
    let sheet = [
        rule(None, None, List::new(&classes)),
        rule(None, Some(5), List::EMPTY),
    ];
    keep(&mut document, &[Op::Sheet(List::new(&sheet))]);
    assert_eq!(fills(&document), [RED, GREEN, RED, BLACK]);
    keep(
        &mut document,
        &[set(2, Attribute::Class(List::new(&classes)))],
    );
    assert_eq!(fills(&document), [RED, BLUE, RED, BLACK]);
    keep(&mut document, &[set(4, Attribute::Id(5))]);
    assert_eq!(fills(&document), [RED, BLUE, RED, BLUE]);
    // Without them it is as before.
    let unset = |element, name| Op::Unset { element, name };
    keep(
        &mut document,
        &[
            unset(2, Name::Class),
            unset(4, Name::Id),
            unset(1, Name::Fill),
        ],
    );
    assert_eq!(fills(&document), [BLACK, GREEN, BLACK, BLACK]);
    let sheet = [rule(Some(Kind::Group), None, List::EMPTY)];
    keep(&mut document, &[Op::Sheet(List::new(&sheet))]);
    assert_eq!(fills(&document), [BLUE, GREEN, BLUE, BLACK]);
    keep(&mut document, &[Op::Sheet(List::EMPTY)]);
    assert_eq!(fills(&document), [BLACK, GREEN, BLACK, BLACK]);
}

/// `currentColor` is handed on as that word, and each takes its own color.
#[test]
fn the_current_color_is_each_elements_own() {
    let mut document = page();
    let color = |element, r| set(element, Attribute::Color(Color::rgb(r, 0, 0)));
    let ink = set(1, Attribute::Fill(Ink::CurrentColor));
    keep(&mut document, &[ink, color(1, 10), color(2, 20)]);
    let is = |handle| {
        let style = style(&document, handle);
        style.of(style.fill).unwrap().r
    };
    assert_eq!([is(1), is(2), is(3)], [10, 20, 10]);
}

#[test]
fn display_is_not_handed_on_and_still_hides_all_below() {
    let mut document = page();
    let drawn = |document: &Document, handle| document.look(handle).unwrap().drawn.unwrap();
    let display = |v| set(1, Attribute::Display(v));
    keep(&mut document, &[display(Display::None)]);
    let below = drawn(&document, 2);
    assert_eq!((below.style.display, below.place), (Display::Inline, None));
    assert!(below.covers.is_empty() && drawn(&document, 1).covers_all.is_empty());
    keep(&mut document, &[display(Display::Inline)]);
    assert_eq!(drawn(&document, 1).covers_all, r(0, 0, 8, 8));
}

/// The box and the size of the root: as large as it fits, in the middle.
#[test]
fn a_view_box_fits_the_middle_of_the_size() {
    let mut document = page();
    let view = |x, y, width, height| {
        set(
            ROOT,
            Attribute::ViewBox(ViewBox {
                x: n(x),
                y: n(y),
                width: n(width),
                height: n(height),
            }),
        )
    };
    let covers = |document: &Document| document.look(4).unwrap().drawn.unwrap().covers;
    // 800 by 600: twice as large, and 200 from the left.
    keep(&mut document, &[view(0.0, 0.0, 200.0, 300.0)]);
    assert_eq!(covers(&document), r(200, 0, 216, 16));
    keep(&mut document, &[view(-10.0, 5.0, 200.0, 300.0)]);
    assert_eq!(covers(&document), r(220, -10, 236, 6));
    document.resize(
        aspis_svg::Size {
            width: 200,
            height: 900,
        },
        &Uneven,
    );
    assert_eq!(covers(&document), r(10, 295, 18, 303));
    // Its own width and height are what it fits into.
    keep(
        &mut document,
        &[
            set(ROOT, Attribute::Width(n(400.0))),
            set(ROOT, Attribute::Height(n(600.0))),
        ],
    );
    assert_eq!(covers(&document), r(20, -10, 36, 6));
    // Without a width nothing is drawn.
    keep(&mut document, &[view(0.0, 0.0, 0.0, 300.0)]);
    assert!(covers(&document).is_empty());
}
