// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person sees of dm's look, read from the documents that Display SVG
//! has. The numbers and the colors stand here once more, as the plan has them,
//! so that a mistake in the drawing doesn't agree with itself.

mod common;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use aspis_display_svg::Mode;
use aspis_dm::{
    dm::{Dm, name},
    windows::Holds,
};
use aspis_pad::transcript::{Kind as Means, Span};
use aspis_raster::Color;
use aspis_svg::{Document, Handle, Ink, Kind, ROOT};
use stage::Stage;
use world::{ENTER, LEFT, World, f, texts};

const WHITE: Color = Color::rgb(0xff, 0xff, 0xff);
const BLACK: Color = Color::rgb(0, 0, 0);
/// The ground, and the title and frame.
const BROWN: [Color; 2] = [Color::rgb(0xf0, 0xf0, 0xaa), Color::rgb(0x96, 0x5a, 0x00)];
const GREEN: [Color; 2] = [Color::rgb(0xf0, 0xff, 0xbe), Color::rgb(0x1e, 0x9b, 0x00)];
const RED: [Color; 2] = [Color::rgb(0xff, 0xf0, 0xb4), Color::rgb(0xd2, 0x14, 0x00)];
const BLUE: [Color; 2] = [Color::rgb(0xff, 0xff, 0xe6), Color::rgb(0x3c, 0x3c, 0xc8)];
const SHIFT: u8 = 1;

/// Something that is drawn: its kind, its first column and row, how wide and
/// high it is, its color, and its text.
#[derive(Clone, Debug, PartialEq)]
struct Piece {
    kind: Kind,
    at: (i32, i32),
    size: (i32, i32),
    color: Color,
    text: String,
}

/// All that is drawn, from the back to the front.
fn pieces(document: &Document) -> Vec<Piece> {
    let mut all = Vec::new();
    let mut next: Vec<Handle> = vec![ROOT];
    while let Some(number) = next.pop() {
        let look = document.look(number).unwrap();
        if let Some(drawn) = look.drawn.filter(|d| !d.covers.is_empty())
            && let Ink::Color(color) = drawn.style.fill
        {
            let covers = drawn.covers;
            all.push(Piece {
                kind: look.kind,
                at: (covers.x0, covers.y0),
                size: (covers.x1 - covers.x0, covers.y1 - covers.y0),
                color,
                text: look.text.to_string(),
            });
        }
        let below: Vec<_> = document.children(number).collect();
        next.extend(below.iter().rev());
    }
    all
}

fn root(w: &World) -> Vec<Piece> {
    pieces(w.root())
}

fn pad(w: &World, pad: u32) -> Vec<Piece> {
    pieces(w.document(w.dm.canvas(pad).unwrap().surface().unwrap()))
}

/// Whether there is a rectangle of this color at just this place.
fn has(all: &[Piece], at: (i32, i32), size: (i32, i32), color: Color) -> bool {
    let is = |p: &&Piece| p.kind == Kind::Rect && p.at == at && p.size == size;
    all.iter().filter(is).any(|p| p.color == color)
}

/// How far inside of its cell a letter's picture begins, right of the cell's side
/// and below its top. These are the console's letters, 7 by 16, in the cells of 9 by
/// 19 that the font will have.
const INSET: (i32, i32) = (1, 3);

/// The text whose first cell begins in this column and that stands in this row's
/// line, with its color.
fn text(all: &[Piece], (x, y): (i32, i32)) -> Option<(&str, Color)> {
    let is = |p: &&Piece| {
        let rows = p.at.1..p.at.1 + p.size.1;
        !p.text.is_empty() && p.at.0 == x + INSET.0 && rows.contains(&y)
    };
    let mut found = all.iter().filter(is);
    let one = found.next()?;
    assert!(found.next().is_none(), "two texts at {x}, {y}");
    Some((&one.text, one.color))
}

fn logged_in() -> World {
    World::logged_in(Stage::small(1024, 768))
}

#[test]
fn a_window_has_apollos_frame_and_title() {
    let mut w = logged_in();
    w.tap(f(1), SHIFT);
    let all = root(&w);
    // The first is 725 wide and 708 high, and the second has the rest.
    for (x, wide, name, [pale, dark]) in [(0, 725, "pad0000", BROWN), (725, 299, "pad0001", GREEN)]
    {
        let y = 30;
        assert!(has(&all, (x, y), (wide, 708), pale), "{name}");
        assert!(has(&all, (x + 3, y + 2), (wide - 6, 24), dark), "{name}");
        // The frame is one wide, and there is none above.
        assert!(has(&all, (x, y + 2), (1, 706), dark), "{name}");
        assert!(has(&all, (x + wide - 1, y + 2), (1, 706), dark), "{name}");
        assert!(has(&all, (x, y + 707), (wide, 1), dark), "{name}");
        // White letters on the dark ground.
        assert_eq!(text(&all, (x + 7, y + 14)), Some((name, WHITE)));
        for from_right in [113, 83, 53] {
            let at = (x + wide - from_right, y + 5);
            assert!(has(&all, at, (19, 19), pale), "{name} {from_right}");
        }
    }
}

/// Four digits, as on Apollo, and more once they are used up.
#[test]
fn pads_are_named_in_the_order_in_which_they_open() {
    let names = [
        (1, "pad0000"),
        (2, "pad0001"),
        (10_000, "pad9999"),
        (10_001, "pad10000"),
    ];
    for (pad, called) in names {
        assert_eq!(name(pad), called);
    }
    assert_eq!(name(u32::MAX), "pad4294967294");
}

/// What a program calls its pad stands to the right of dm's own name for it,
/// and never in its place.
#[test]
fn a_programs_title_stands_beside_the_pads_name() {
    let mut w = logged_in();
    let by = w.run_in(1);
    let title = |w: &World| text(&root(w), (7, 44)).map(|(text, _)| text.to_owned());
    for (words, shown) in [
        ("processes", "pad0000  processes"),
        ("pad0007", "pad0000  pad0007"),
        ("", "pad0000"),
    ] {
        w.pads.set_title(by, words.as_bytes()).unwrap();
        w.rest();
        assert_eq!(title(&w).as_deref(), Some(shown));
    }
}

/// The boxes' letters: whether a window takes typing or is only read, and
/// whether it is held.
#[test]
fn the_boxes_say_what_a_window_does() {
    let mut w = logged_in();
    let modes = |w: &World, pad: u32| {
        let area = w.area(pad);
        let all = root(w);
        [113, 83, 53].map(|from_right| {
            let at = (area.x + area.wide - from_right + 5, area.y + 14);
            let found = text(&all, at);
            assert!(found.is_none_or(|(_, color)| color == BLACK));
            found.map_or(String::new(), |(text, _)| text.to_owned())
        })
    };
    assert_eq!(modes(&w, 1), ["I", "", ""]);
    // Held.
    w.tap(f(9), 0);
    assert_eq!(modes(&w, 1), ["I", "H", ""]);
    w.tap(f(9), 0);
    assert_eq!(modes(&w, 1), ["I", "", ""]);
    // A page of help is only read.
    w.tap(f(9), SHIFT);
    let page = w.pad();
    assert_eq!(modes(&w, page), ["R", "", ""]);
    w.command("wh -on");
    assert_eq!(modes(&w, page), ["R", "H", ""]);
    assert_eq!(modes(&w, 1), ["I", "", ""]);
}

/// The console's window is only read as well.
#[test]
fn the_console_is_only_read() {
    let mut w = World::new(Stage::small(1024, 768));
    w.logs = true;
    w.log_in();
    w.command("tn");
    let area = w.dm.windows().of(Holds::Console).unwrap().area;
    let at = (area.x + area.wide - 113 + 5, area.y + 14);
    assert_eq!(text(&root(&w), at), Some(("R", BLACK)));
}

/// The paths in the row at the bottom, by their first columns and rows, and
/// their colors. A window's sign is one too, and is above that row.
fn bells(all: &[Piece]) -> Vec<((i32, i32), Color)> {
    let paths = all.iter().filter(|p| p.kind == Kind::Path && p.at.1 >= 738);
    paths.map(|p| (p.at, p.color)).collect()
}

/// The sign in each window's lower right corner, for whoever takes hold there:
/// three steps in the window's dark color, over whatever a program draws. The
/// console's window has it too.
#[test]
fn each_window_has_its_sign() {
    let mut w = World::new(Stage::small(1024, 768));
    w.logs = true;
    w.log_in();
    for wide in 0..3 {
        let all = root(&w);
        for one in w.dm.windows().shown() {
            let area = one.area;
            // 12 pixels, with 2 free beside the frame, which is 1 wide.
            let at = (area.right() - 15, area.below() - 15);
            let is = |p: &Piece| p.kind == Kind::Path && p.at == at && p.size == (12, 12);
            let signs: Vec<usize> = (0..all.len()).filter(|n| is(&all[*n])).collect();
            let [sign] = signs[..] else {
                panic!("{wide}: {signs:?} at {at:?}");
            };
            assert_eq!(all[sign].color, one.pair.dark);
            // Its surface is drawn before it. Both are elements of the document,
            // and the surface's covers all of the window's inside.
            let inside = format!(
                "PixelRect {{ x0: {}, y0: {}, x1: {}, y1: {} }}",
                area.x + 1,
                area.y + 26,
                area.right() - 1,
                area.below() - 1
            );
            let drawn = world::drawn(w.root());
            let surface = drawn
                .iter()
                .position(|d| d.contains(&inside) && !d.starts_with("Rect"));
            let place = format!("x0: {}, y0: {}", at.0, at.1);
            let path = drawn
                .iter()
                .position(|d| d.starts_with("Path") && d.contains(&place));
            assert!(surface.unwrap() < path.unwrap(), "{drawn:#?}");
        }
        w.tap(f(1), SHIFT);
        w.tap(f(4), 0);
        w.tap(LEFT, 0);
        w.tap(ENTER, 0);
    }
}

/// Whatever is typed, and however wide the window is, no letter of the input
/// line is under the sign.
#[test]
fn the_sign_hides_no_letter_that_is_typed() {
    let mut w = logged_in();
    let by = w.run_in(1);
    w.pads.set_prompt(by, b"$ ").unwrap();
    for _ in 0..12 {
        w.types(&"W".repeat(25));
    }
    let mut most = 0;
    for step in 0..46 {
        let all = pad(&w, 1);
        let ground = all[0].size;
        assert_eq!(ground.0, w.area(1).wide - 2);
        let sign = (ground.0 - 14, ground.1 - 14);
        let letters = all.iter().filter(|p| !p.text.is_empty());
        let mut right = 0;
        for p in letters.clone().filter(|p| p.text.contains('W')) {
            let end = (p.at.0 + p.size.0, p.at.1 + p.size.1);
            right = right.max(end.0);
            assert!(end.0 <= sign.0 || end.1 <= sign.1, "{step}: {p:?}");
        }
        // And no more than three cells are free for it.
        assert!(
            right > ground.0 - 1 - 3 * 9,
            "{step}: {right} of {ground:?}"
        );
        most = most.max(letters.count());
        // One pixel wider or narrower, down to the smallest and back up.
        let area = w.area(1);
        let from = (area.right() - 1, area.y + 200);
        let by = match step {
            20 => -2_000,
            21 => 1_000,
            _ => -1,
        };
        w.press(from);
        w.moves((from.0 - 20, from.1));
        let to = ((from.0 + by).clamp(0, 1023), from.1);
        w.moves(to);
        w.lets_go(to);
    }
    assert!(most > 5);
}

/// Two bells are there exactly while a window calls.
#[test]
fn the_bells_show_while_the_alarm_is_lit() {
    let mut w = logged_in();
    w.tap(f(1), SHIFT);
    let by = w.run_in(1);
    let check = |w: &World, dm: &Dm, is_lit: bool| {
        assert_eq!(dm.alarm().is_some(), is_lit);
        let all = root(w);
        // Black, 10 and 27 right of the window's side, and 8 below its top. The
        // shape begins one further in both.
        let there = [((497, 747), BLACK), ((514, 747), BLACK)];
        let there = if is_lit { &there[..] } else { &[] };
        assert_eq!(bells(&all), there);
    };
    check(&w, &w.dm, false);
    w.command("wfull");
    check(&w, &w.dm, false);
    w.write(by, "somebody");
    w.rest();
    check(&w, &w.dm, true);
    w.command("aa");
    check(&w, &w.dm, false);
    w.write(by, "somebody");
    w.rest();
    check(&w, &w.dm, true);
    // Neither they nor anything else of the row is beside a login's pad.
    w.f12();
    assert_eq!(bells(&root(&w)), []);
    assert!(root(&w).iter().all(|p| p.at.1 < 738));
    w.tap(world::ESCAPE, 0);
    check(&w, &w.dm, true);
}

#[test]
fn the_bar_and_the_bottom_row_have_their_colors() {
    let mut w = logged_in();
    w.command("nonsense");
    let all = root(&w);
    assert!(has(&all, (0, 0), (1024, 30), BLUE[0]));
    assert_eq!(text(&all, (7, 14)), Some((aspis_version::NAME, BLACK)));
    let row = [(0, 487, BLUE), (486, 53, RED), (538, 486, GREEN)];
    // What dm says can need more rows, and then it is higher.
    w.tap(LEFT, 0);
    let all = root(&w);
    for (x, wide, [pale, dark]) in row {
        assert!(has(&all, (x, 738), (wide, 30), pale), "{x}");
        assert!(has(&all, (x, 738), (wide, 1), dark), "{x}");
        assert!(has(&all, (x, 767), (wide, 1), dark), "{x}");
    }
    let (said, color) = text(&all, (538 + 7, 752)).unwrap();
    assert!(!said.is_empty() && color == BLACK);
    // What is marked on dm's line is as high as its cells, as in a pad.
    w.tap(f(1), 0);
    w.types("abc");
    w.tap(f(5), 0);
    w.tap(LEFT, 0);
    w.tap(LEFT, 0);
    let marked = |all: &[Piece]| -> Vec<Piece> {
        let is = |p: &&Piece| p.kind == Kind::Rect && p.size.1 == 19 && p.size.0 == 2 * 9;
        all.iter().filter(is).cloned().collect()
    };
    let found = marked(&root(&w));
    let [mark] = &found[..] else {
        panic!("{found:?}");
    };
    // Its letters stand on row 20 of the window, 15 below their cell's top, where
    // the ground begins.
    let before = "Command: a".len() as i32;
    assert_eq!((mark.at, mark.color), ((7 + before * 9, 743), BLUE[1]));
    w.tap(world::ESCAPE, 0);
    assert_eq!(marked(&root(&w)), []);
}

/// The time is never cut off for the realm's name, which is in the middle, and the
/// texts are beside each other.
#[test]
fn the_bar_says_the_whole_time() {
    const TIME: &str = "2027-02-01 00:00 UTC";
    for wide in [1024, 1280, 1920] {
        let mut w = World::of(Stage::small(wide, 768), Dm::trial);
        w.f12();
        w.tap(ENTER, 0);
        w.with(|dm, _| dm.set_time(TIME));
        w.rest();
        let of_bar = root(&w).into_iter().filter(|p| p.at.1 < 30);
        let mut texts: Vec<Piece> = of_bar.filter(|p| !p.text.is_empty()).collect();
        texts.sort_by_key(|p| p.at.0);
        let [version, place, right] = &texts[..] else {
            panic!("{wide}: {texts:?}");
        };
        assert_eq!(right.text, format!("Nobody is logged in   {TIME}"));
        let end = |p: &Piece| p.at.0 + 9 * p.text.chars().count() as i32;
        assert!(end(version) < place.at.0 && end(place) < right.at.0);
        assert!(end(right) < wide && !place.text.is_empty());
    }
}

/// A heading, what a program calls strong and a command's question are bold, and
/// nothing else is: each text has the weight of its kind alone.
#[test]
fn headings_and_what_is_strong_are_bold() {
    let mut w = logged_in();
    let by = w.shell(1);
    for (text, kind) in [
        ("plain words", Means::Plain),
        ("name  kind", Means::Heading),
        ("Delete it?", Means::Strong),
        ("? No such thing.", Means::Error),
    ] {
        let line = [Span {
            text: text.as_bytes(),
            kind,
            names: None,
        }];
        w.pads.write(w.stage.now, by, &[&line]).unwrap();
    }
    // Two weights in one line.
    let line = [
        Span::plain(b"then "),
        Span {
            text: b"loud",
            kind: Means::Strong,
            names: None,
        },
    ];
    w.pads.write(w.stage.now, by, &[&line]).unwrap();
    w.rest();
    w.types("typed");
    let surface = w.dm.canvas(1).unwrap().surface().unwrap();
    let document = w.document(surface);
    let weight = |text: &str| {
        let mut next: Vec<Handle> = vec![ROOT];
        let mut found = vec![];
        while let Some(number) = next.pop() {
            let look = document.look(number).unwrap();
            if look.text.trim_end() == text {
                found.extend(look.drawn.map(|d| d.style.font_weight));
            }
            next.extend(document.children(number));
        }
        found
    };
    for text in ["name  kind", "Delete it?", "loud"] {
        assert_eq!(weight(text), [700], "{text}");
    }
    for text in ["plain words", "? No such thing.", "then", "typed"] {
        assert_eq!(weight(text), [400], "{text}");
    }
}

/// dm's own lines are white on the dark color, and whatever a program writes,
/// and whatever it says that it means, is black on the pale ground.
#[test]
fn no_program_writes_a_line_that_looks_like_dms() {
    let mut w = logged_in();
    let by = w.shell(1);
    let kinds = [
        Means::Plain,
        Means::Dim,
        Means::Strong,
        Means::Heading,
        Means::Warning,
        Means::Error,
        Means::Command,
        Means::Path,
        Means::Object,
    ];
    let says = format!("{}  The shell has ended.", aspis_version::NAME);
    for kind in kinds {
        let line = [Span {
            text: says.as_bytes(),
            kind,
            names: Some(b"/x"),
        }];
        w.stage.now += 1_000_000_000;
        w.pads.write(w.stage.now, by, &[&line]).unwrap();
    }
    w.pads.set_prompt(by, says.as_bytes()).unwrap();
    w.types("typed");
    let [pale, dark] = BROWN;
    let [wide, _] = [723, 681];
    let is_dms = |all: &[Piece], p: &Piece| {
        let (x, y) = p.at;
        let ground = all.iter().any(|g| {
            let rows = g.at.1..g.at.1 + g.size.1;
            let has = g.kind == Kind::Rect && g.at.0 == 0 && g.size == (wide, 19);
            has && g.color == dark && rows.contains(&(y + 2))
        });
        assert_eq!(ground, p.color == WHITE, "{p:?}");
        assert!(ground || p.color == BLACK, "{p:?}");
        assert_eq!((x - INSET.0) % 9, 3, "{p:?}");
        ground
    };
    let all = pad(&w, 1);
    assert_eq!((all[0].size.0, all[0].color), (wide, pale));
    let (dms, others): (Vec<_>, Vec<_>) = all
        .iter()
        .filter(|p| !p.text.is_empty())
        .partition(|p| is_dms(&all, p));
    let words = |all: &[&Piece]| all.iter().map(|p| p.text.clone()).collect::<Vec<_>>();
    // The notice of the version, as wide as the pad. And the first shell ended as
    // this one began.
    let mut own: Vec<String> = aspis_version::lines(80).map(|l| l.to_string()).collect();
    assert_eq!(own[0], aspis_version::NAME);
    own.push("The shell has ended.".into());
    assert_eq!(words(&dms), own);
    let count = words(&others)
        .iter()
        .filter(|t| t.contains("ended"))
        .count();
    assert!(count >= kinds.len(), "{others:?}");
    // And dm says so itself.
    w.with(|_, cx| cx.pads.ended(0, 1));
    w.rest();
    let all = pad(&w, 1);
    let dms = all.iter().filter(|p| !p.text.is_empty() && is_dms(&all, p));
    let ended = dms.filter(|p| p.text == own[own.len() - 1]).count();
    assert_eq!(ended, 2);
}

/// While a passphrase is asked for, that pad and the bar are all there is.
#[test]
fn a_login_has_the_bar_and_its_pad() {
    let mut w = World::new(Stage::small(1024, 768));
    w.f12();
    assert!(matches!(w.stage.mode(), Mode::Entry { .. }));
    let all = root(&w);
    assert!(has(&all, (0, 0), (1024, 30), BLUE[0]));
    let texts = texts(w.root());
    assert!(texts.values().any(|t| t == "no date"), "{texts:?}");
    assert!(all.iter().all(|p| p.kind != Kind::Rect || p.at.1 < 30));
    w.types("ada");
    w.tap(ENTER, 0);
    assert_eq!(root(&w), all);
}
