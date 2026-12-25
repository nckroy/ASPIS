// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The form of a batch in octets.

use aspis_raster::{Color, Factor, FillRule, Num, Opacity, Point, Transform};
use aspis_svg::{
    Attribute, Batch, Display, FontFamily, Ink, Kind, List, Name, Op, Problem, Refused, Rule,
    Segment, Step, TextAnchor, ViewBox, Visibility, WhiteSpace,
    batch::{Written, write},
};

fn n(raw: i32) -> Num {
    Num::from_raw(raw)
}

const fn p(x: i32, y: i32) -> Point {
    Point::new(Num::from_raw(x), Num::from_raw(y))
}

const POINTS: [Point; 2] = [p(1, 2), p(3, 4)];

const PATH: [Segment; 6] = [
    Segment::Move(p(1, 2)),
    Segment::Line(p(3, 4)),
    Segment::Quad(p(5, 6), p(7, 8)),
    Segment::Cubic(p(9, 10), p(11, 12), p(13, 14)),
    Segment::Arc {
        rx: Num::from_raw(15),
        ry: Num::from_raw(-16),
        turn: Num::from_raw(17),
        large: true,
        sweep: false,
        end: p(18, 19),
    },
    Segment::Close,
];

const STEPS: [Step; 7] = [
    Step::Matrix(Transform::IDENTITY),
    Step::Translate(Num::from_raw(1), Num::from_raw(2)),
    Step::Scale(Factor::from_raw(3), Factor::from_raw(-4)),
    Step::Rotate(Num::from_raw(5)),
    Step::RotateAbout(Num::from_raw(6), p(7, 8)),
    Step::SkewX(Num::from_raw(9)),
    Step::SkewY(Num::from_raw(10)),
];

/// One of each attribute.
fn attributes() -> Vec<Attribute<'static>> {
    let v = n(0x0102_0304);
    vec![
        Attribute::X(v),
        Attribute::Y(v),
        Attribute::Width(v),
        Attribute::Height(v),
        Attribute::Rx(v),
        Attribute::Ry(v),
        Attribute::Cx(v),
        Attribute::Cy(v),
        Attribute::R(v),
        Attribute::X1(v),
        Attribute::Y1(v),
        Attribute::X2(v),
        Attribute::Y2(v),
        Attribute::Dx(v),
        Attribute::Dy(v),
        Attribute::ViewBox(ViewBox {
            x: n(1),
            y: n(2),
            width: n(3),
            height: n(4),
        }),
        Attribute::Transform(List::new(&STEPS)),
        Attribute::Points(List::new(&POINTS)),
        Attribute::Path(List::new(&PATH)),
        Attribute::Id(7),
        Attribute::Class(List::new(&[1, 2, 3])),
        Attribute::Surface(1 << 40),
        Attribute::Color(Color::rgba(1, 2, 3, 4)),
        Attribute::Fill(Ink::CurrentColor),
        Attribute::FillOpacity(Opacity(0x0102)),
        Attribute::FillRule(FillRule::EvenOdd),
        Attribute::Stroke(Ink::Color(Color::rgba(1, 2, 3, 4))),
        Attribute::StrokeOpacity(Opacity(3)),
        Attribute::StrokeWidth(v),
        Attribute::Display(Display::None),
        Attribute::Visibility(Visibility::Hidden),
        Attribute::FontFamily(FontFamily::Sans),
        Attribute::FontSize(v),
        Attribute::FontWeight(700),
        Attribute::TextAnchor(TextAnchor::End),
        Attribute::WhiteSpace(WhiteSpace::Pre),
    ]
}

/// Reads a batch, and answers its operations as text with their places.
fn read(octets: &[u8]) -> Result<Vec<(u32, String)>, Refused> {
    let mut all = Vec::new();
    Written(octets).each(&mut |at, op| {
        all.push((at, format!("{op:?}")));
        Ok(())
    })?;
    Ok(all)
}

fn malformed(octets: &[u8], at: u32) {
    let refused = Refused::Bad {
        problem: Problem::Malformed,
        at,
        element: None,
    };
    assert_eq!(read(octets), Err(refused), "{octets:?}");
}

fn with_all(then: impl FnOnce(&[Op<'_>])) {
    let attributes = attributes();
    let style: Vec<_> = attributes
        .iter()
        .copied()
        .filter(|a| a.name().is_style())
        .collect();
    let rules = [
        Rule {
            kind: Some(Kind::Text),
            id: Some(9),
            classes: List::new(&[4, 5]),
            sets: List::new(&style),
        },
        Rule {
            kind: None,
            id: None,
            classes: List::EMPTY,
            sets: List::EMPTY,
        },
    ];
    let mut ops = vec![
        Op::Create {
            element: 1,
            kind: Kind::Path,
        },
        Op::Unset {
            element: 2,
            name: Name::WhiteSpace,
        },
        Op::Text {
            element: 3,
            text: "a\u{e9}\u{1f600}",
        },
        Op::Insert {
            element: 4,
            into: 5,
            before: None,
        },
        Op::Insert {
            element: 4,
            into: 5,
            before: Some(6),
        },
        Op::Remove { element: 7 },
        Op::Sheet(List::new(&rules)),
    ];
    ops.extend(
        attributes
            .iter()
            .map(|&value| Op::Set { element: 8, value }),
    );
    then(&ops);
}

#[test]
fn each_operation_comes_back_as_it_was() {
    with_all(|ops| {
        let octets = write(ops);
        let mut left = ops.iter();
        Written(&octets)
            .each(&mut |at, op| {
                let is = left.next().unwrap();
                assert_eq!(op, *is);
                assert_eq!(format!("{op:?}"), format!("{is:?}"));
                // Written again it is the same, so there is one way to say it.
                let again = write(&[op]);
                assert_eq!(octets[at as usize..][..again.len()], again[..]);
                Ok(())
            })
            .unwrap();
        assert!(left.next().is_none());
        assert_eq!(Written(&octets).end() as usize, octets.len());
    });
}

#[test]
fn there_is_an_attribute_for_each_name_with_its_number() {
    let names: Vec<_> = attributes().iter().map(Attribute::name).collect();
    assert_eq!(names, Name::ALL);
    for value in attributes() {
        let octets = write(&[Op::Set { element: 0, value }]);
        assert_eq!(octets[5], value.name().number(), "{value:?}");
    }
    for number in 0..=255 {
        let name = Name::from_number(number);
        assert_eq!(name.map(Name::number), name.and(Some(number)));
        assert_eq!(name.is_some(), number < 36);
        assert_eq!(Kind::from_number(number).is_some(), number < 14);
    }
}

#[test]
fn a_batch_by_hand() {
    let points = [p(1, -1)];
    let ops = [
        Op::Create {
            element: 0x0102_0304,
            kind: Kind::Polygon,
        },
        Op::Set {
            element: 5,
            value: Attribute::Points(List::new(&points)),
        },
        Op::Insert {
            element: 5,
            into: 0,
            before: Some(6),
        },
    ];
    #[rustfmt::skip]
    let by_hand = [
        1, 1, 2, 3, 4, 9,
        2, 0, 0, 0, 5, 17, 0, 0, 0, 8, 0, 0, 0, 1, 255, 255, 255, 255,
        5, 0, 0, 0, 5, 0, 0, 0, 0, 1, 0, 0, 0, 6,
    ];
    assert_eq!(write(&ops), by_hand);
    let places: Vec<_> = read(&by_hand).unwrap().iter().map(|(at, _)| *at).collect();
    assert_eq!(places, [0, 6, 24]);
}

/// A batch that is cut off anywhere inside an operation is refused there.
#[test]
fn a_cut_batch_is_malformed_where_the_operation_starts() {
    with_all(|ops| {
        let octets = write(ops);
        let mut starts: Vec<_> = read(&octets).unwrap().iter().map(|(at, _)| *at).collect();
        starts.push(octets.len() as u32);
        for cut in 0..octets.len() {
            let last = *starts.iter().rfind(|s| **s as usize <= cut).unwrap();
            if last as usize == cut {
                assert!(read(&octets[..cut]).is_ok());
            } else {
                malformed(&octets[..cut], last);
            }
        }
    });
}

#[test]
fn what_is_no_operation_is_malformed() {
    // No such operation, kind, name, attribute, ink, or piece of a path.
    malformed(&[0], 0);
    malformed(&[8, 0, 0, 0, 1], 0);
    malformed(&[1, 0, 0, 0, 1, 14], 0);
    malformed(&[3, 0, 0, 0, 1, 36], 0);
    malformed(&[2, 0, 0, 0, 1, 36, 0, 0, 0, 0], 0);
    malformed(&[2, 0, 0, 0, 1, 23, 3], 0);
    malformed(&[2, 0, 0, 0, 1, 18, 0, 0, 0, 1, 7], 0);
    malformed(&[2, 0, 0, 0, 1, 18, 0, 0, 0, 1, 0], 0);
    // Another word than 0 or 1 for something that may be missing, for an
    // arc's flag and for a rule.
    malformed(&[5, 0, 0, 0, 1, 0, 0, 0, 0, 2], 0);
    malformed(&[2, 0, 0, 0, 1, 25, 2], 0);
    let arc = [PATH[0], PATH[4]];
    let mut octets = write(&[Op::Set {
        element: 1,
        value: Attribute::Path(List::new(&arc)),
    }]);
    let flag = octets.len() - 10;
    assert_eq!(octets[flag], 1);
    octets[flag] = 2;
    malformed(&octets, 0);
    // A text that isn't UTF-8.
    malformed(&[4, 0, 0, 0, 1, 0, 0, 0, 1, 0x80], 0);
    // A list whose length ends inside an item, and one with a length past the
    // end.
    malformed(&[2, 0, 0, 0, 1, 20, 0, 0, 0, 3, 0, 0, 0, 1], 0);
    malformed(&[2, 0, 0, 0, 1, 20, 255, 255, 255, 255, 0, 0, 0, 1], 0);
    // The second operation is wrong, and the first was handed over.
    malformed(&[6, 0, 0, 0, 1, 9], 5);
}

#[test]
fn a_reader_that_stops_is_not_asked_again() {
    let octets = write(&[Op::Remove { element: 1 }, Op::Remove { element: 2 }]);
    let no = Refused::Memory { room: 0, at: 9 };
    let mut asked = 0;
    let said = Written(&octets).each(&mut |_, _| {
        asked += 1;
        Err(no)
    });
    assert_eq!((said, asked), (Err(no), 1));
}
