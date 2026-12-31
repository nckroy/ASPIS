// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A batch in the wire encoding of `aspis.surface/1`'s operations.
//!
//! The reader takes one operation at a time, and hands lists on without
//! looking at them again. So [`strict`] holds it to a plain reading of all.

use aspis_display_svg::batch::{Sent, write};
use aspis_interfaces::aspis::surface::v1::{self as surface, consts, types};
use aspis_raster::{Color, Factor, FillRule, Num, Opacity, Point, Transform};
use aspis_svg::{
    Attribute, Batch, Display, Families, FontFamily, Generic, Ink, Kind, List, Name, Op, Problem,
    Refused, Rule, Segment, Step, TextAnchor, ViewBox, Visibility, WhiteSpace, limits,
};

use idl_rt::wire::{DecodeCx, EncodeCx, Mode, Reader, Writer};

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
        Attribute::FontFamily(FontFamily::Console),
        Attribute::FontFamily(FontFamily::List(15)),
        Attribute::FontSize(v),
        Attribute::FontWeight(700),
        Attribute::TextAnchor(TextAnchor::End),
        Attribute::WhiteSpace(WhiteSpace::Pre),
    ]
}

/// Reads a batch, and answers its operations as text with their places.
fn read(octets: &[u8]) -> Result<Vec<(u32, String)>, Refused> {
    let mut all = Vec::new();
    let done = Sent(octets).each(&mut |at, op| {
        all.push((at, format!("{op:?}")));
        Ok(())
    });
    assert_eq!(done.is_ok(), strict(octets), "{octets:?}");
    done.map(|()| all)
}

/// Whether the octets are operations to their end, by the generated decoder
/// alone, and whether they are the only ones that say so.
fn strict(octets: &[u8]) -> bool {
    let mut r = Reader::new(octets);
    let mut again = Vec::new();
    while !r.is_empty() {
        let mut cx = DecodeCx::new(surface::MINOR, Mode::Strict, 0);
        let Ok(one) = types::Operation::decode(&mut r, &mut cx) else {
            return false;
        };
        let mut room = vec![0; octets.len()];
        let mut w = Writer::new(&mut room);
        one.encode(&mut w, &EncodeCx::at(surface::MINOR)).unwrap();
        again.extend_from_slice(w.written());
    }
    assert_eq!(again, octets);
    true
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
    let style = attributes.iter().copied();
    let mut style: Vec<_> = style.filter(|a| a.name().is_style()).collect();
    // One of a kind.
    style.dedup_by_key(|a| a.name());
    assert_eq!(style.len(), consts::MAX_SETS as usize);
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
    let lists = [
        Families {
            names: List::new(&["Noto Sans Mono", "\u{e9}"]),
            generic: Generic::Sans,
        },
        Families {
            names: List::EMPTY,
            generic: Generic::Mono,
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
        Op::Families(List::new(&lists)),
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
        let octets = write(ops).unwrap();
        let mut left = ops.iter();
        Sent(&octets)
            .each(&mut |at, op| {
                let is = left.next().unwrap();
                assert_eq!(op, *is);
                assert_eq!(format!("{op:?}"), format!("{is:?}"));
                // Written again it is the same, so there is one way to say it.
                let again = write(&[op]).unwrap();
                assert_eq!(octets[at as usize..][..again.len()], again[..]);
                Ok(())
            })
            .unwrap();
        assert!(left.next().is_none());
        assert_eq!(Sent(&octets).end() as usize, octets.len());
    });
}

#[test]
fn there_is_an_attribute_for_each_name_with_its_number() {
    let mut names: Vec<_> = attributes().iter().map(Attribute::name).collect();
    // A family is said in three ways.
    names.dedup();
    assert_eq!(names, Name::ALL);
    for value in attributes() {
        let octets = write(&[Op::Set { element: 0, value }]).unwrap();
        // The operation, the element, and then the attribute's arm, whose
        // number is one more than the name's. Style has an arm for itself.
        let (arm, style) = octets[6..].split_first_chunk().unwrap();
        let mut arm = u16::from_be_bytes(*arm);
        assert_eq!(arm == 23, value.name().is_style());
        if arm == 23 {
            arm = u16::from_be_bytes([style[0], style[1]]);
        }
        assert_eq!(arm, u16::from(value.name().number()) + 1, "{value:?}");
    }
    for name in Name::ALL {
        let octets = write(&[Op::Unset {
            element: 0,
            name: *name,
        }])
        .unwrap();
        assert_eq!(octets[6..], [name.number()], "{name:?}");
    }
    for kind in Kind::ALL {
        let octets = write(&[Op::Create {
            element: 0,
            kind: *kind,
        }])
        .unwrap();
        assert_eq!(octets[6..], [kind.number()], "{kind:?}");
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
        0, 1, 1, 2, 3, 4, 9,
        0, 2, 0, 0, 0, 5, 0, 18, 0, 0, 0, 1, 0, 0, 0, 1, 255, 255, 255, 255,
        0, 5, 0, 0, 0, 5, 0, 0, 0, 0, 1, 0, 0, 0, 6,
    ];
    assert_eq!(write(&ops).unwrap(), by_hand);
    let places: Vec<_> = read(&by_hand).unwrap().iter().map(|(at, _)| *at).collect();
    assert_eq!(places, [0, 7, 27]);
}

/// A batch that is cut off anywhere inside an operation is refused there.
#[test]
fn a_cut_batch_is_malformed_where_the_operation_starts() {
    with_all(|ops| {
        let octets = write(ops).unwrap();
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
    // No such operation, kind or name.
    malformed(&[0, 0], 0);
    malformed(&[0, 8, 0, 0, 0, 1], 0);
    malformed(&[0, 1, 0, 0, 0, 1, 14], 0);
    malformed(&[0, 3, 0, 0, 0, 1, 36], 0);
    // No such attribute, style, ink or piece of a path.
    malformed(&[0, 2, 0, 0, 0, 1, 0, 24, 0, 0, 0, 0], 0);
    malformed(&[0, 2, 0, 0, 0, 1, 0, 23, 0, 22, 0, 0, 0, 0], 0);
    malformed(&[0, 2, 0, 0, 0, 1, 0, 23, 0, 24, 0, 4], 0);
    malformed(&[0, 2, 0, 0, 0, 1, 0, 19, 0, 0, 0, 1, 0, 7], 0);
    malformed(&[0, 2, 0, 0, 0, 1, 0, 19, 0, 0, 0, 1, 0, 0], 0);
    // Another word than 0 or 1 for something that may be missing, for an
    // arc's flag and for a rule.
    malformed(&[0, 5, 0, 0, 0, 1, 0, 0, 0, 0, 2], 0);
    malformed(&[0, 2, 0, 0, 0, 1, 0, 23, 0, 26, 2], 0);
    let arc = [PATH[0], PATH[4]];
    let mut octets = write(&[Op::Set {
        element: 1,
        value: Attribute::Path(List::new(&arc)),
    }])
    .unwrap();
    let flag = octets.len() - 10;
    assert_eq!(octets[flag], 1);
    octets[flag] = 2;
    malformed(&octets, 0);
    // A text that isn't UTF-8, and one with a letter that no string may have.
    malformed(&[0, 4, 0, 0, 0, 1, 0, 0, 0, 1, 0x80], 0);
    malformed(&[0, 4, 0, 0, 0, 1, 0, 0, 0, 1, 0], 0);
    // A list that ends inside an item, and one with more items than there are.
    malformed(&[0, 2, 0, 0, 0, 1, 0, 21, 0, 0, 0, 1, 0, 0, 1], 0);
    malformed(&[0, 2, 0, 0, 0, 1, 0, 21, 0, 0, 0, 2, 0, 0, 0, 1], 0);
    // The second operation is wrong, and the first was handed over.
    malformed(&[0, 6, 0, 0, 0, 1, 0, 9], 6);
}

/// Whatever one octet is changed to, the reader and the generated decoder say
/// the same.
#[test]
fn any_octet_may_be_wrong() {
    with_all(|ops| {
        let octets = write(ops).unwrap();
        for at in 0..octets.len() {
            for flip in [1, 2, 4, 0x20, 0x80, 0xff] {
                let mut octets = octets.clone();
                octets[at] ^= flip;
                let _ = read(&octets);
            }
        }
    });
}

/// The interface bounds each list by what a document takes, so a client's own
/// binding tells it.
#[test]
fn what_the_interface_has_no_form_for_is_not_written() {
    let set = |value| write(&[Op::Set { element: 1, value }]).is_some();
    let text = |text: &str| write(&[Op::Text { element: 1, text }]).is_some();
    let most = "x".repeat(limits::TEXT_OF_ONE);
    assert!(text(&most) && !text(&format!("{most}x")));
    assert!(text("\u{fffd}") && !text("\0") && !text("\u{ffff}"));
    let classes = [7; limits::CLASSES + 1];
    assert!(set(Attribute::Class(List::new(&classes[1..]))));
    assert!(!set(Attribute::Class(List::new(&classes))));
    let points = vec![p(1, 2); limits::PIECES_OF_ONE];
    assert!(set(Attribute::Points(List::new(&points[1..]))));
    assert!(!set(Attribute::Points(List::new(&points))));
    let path = vec![Segment::Close; limits::PIECES_OF_ONE + 1];
    assert!(set(Attribute::Path(List::new(&path[1..]))));
    assert!(!set(Attribute::Path(List::new(&path))));
    let steps = [STEPS[1]; consts::MAX_STEPS as usize + 1];
    assert!(set(Attribute::Transform(List::new(&steps[1..]))));
    assert!(!set(Attribute::Transform(List::new(&steps))));
    let rule = |sets| Rule {
        kind: None,
        id: None,
        classes: List::EMPTY,
        sets,
    };
    let rules = [rule(List::EMPTY); limits::RULES + 1];
    let sheet = |rules: &[Rule<'_>]| write(&[Op::Sheet(List::new(rules))]).is_some();
    assert!(sheet(&rules[1..]) && !sheet(&rules));
    let red = Attribute::Fill(Ink::Color(Color::rgb(255, 0, 0)));
    // A place isn't style.
    let sets = [red, Attribute::X(n(0))];
    assert!(sheet(&[rule(List::new(&sets[..1]))]));
    assert!(!sheet(&[rule(List::new(&sets))]));
    let lists = |names: &[&str], count| {
        let names = List::new(names);
        let generic = Generic::Mono;
        let lists = vec![Families { names, generic }; count];
        write(&[Op::Families(List::new(&lists))]).is_some()
    };
    assert!(lists(&["Noto Sans Mono"; 4], limits::FAMILIES));
    assert!(!lists(&[], limits::FAMILIES + 1));
    assert!(!lists(&["a"; limits::NAMES + 1], 1));
    assert!(!lists(&["a".repeat(limits::NAME + 1).as_str()], 1));
}

#[test]
fn a_reader_that_stops_is_not_asked_again() {
    let octets = write(&[Op::Remove { element: 1 }, Op::Remove { element: 2 }]).unwrap();
    let no = Refused::Memory { room: 0, at: 9 };
    let mut asked = 0;
    let said = Sent(&octets).each(&mut |_, _| {
        asked += 1;
        Err(no)
    });
    assert_eq!((said, asked), (Err(no), 1));
}
