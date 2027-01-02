// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of font files, `font-file` (C44; ADR 0010, rule 11; ADR 0068,
//! rules 1, 4 and 5): any octets as a font, all that `aspis-fonts` can be asked
//! about them, and the letters that `aspis-text` makes of its answers.
//!
//! An input is a header of [`HEAD`] octets and then the file. Octet 0 is a size
//! in pixels, less [`SIZE`], octets 1 and 2 are a block of 32 characters that is
//! looked at beside those of ASCII, and octet 3 says how many steps the check
//! may take before it is asked again, in units of 16.
//!
//! What is held:
//!
//! - **Nothing panics,** and a file that isn't taken is refused with a sentence.
//! - **The check says the same however it is cut up,** and stops soon after the
//!   steps that it was given.
//! - **What it says of the font is sound,** by the rules of whoever is told it.
//! - **A block of letters is sound** by the same rules, and has the width and the
//!   outline that the font has for each character, and none for the others.
//! - **No letter takes longer than was said of it,** nor longer than a piece of
//!   work may, and its picture is as large as was said.
//!
//! A check of more than [`DEAR`] steps is given up, so that a run stays short:
//! `crates/fonts/tests/hostile.rs` holds the most that one may take. Whether an
//! outline is the right one isn't judged here: `crates/fonts/tests/judge.rs`
//! holds them to `ttf-parser`.
//!
//! The judge takes any [`Reader`], so `tests/oracles.rs` can hand it wrong ones
//! and show that each is seen.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use aspis_fonts::{
    Catalog, Check, Checked, Font, Refused, Tables,
    info::{BLOCK, Block, Extent, Piece},
};
use aspis_raster::{Num, Path, Raster};
use aspis_svg::{Ask, Console, Face, Generic, Glyphs, Letters, Looks, Pen, work};
use aspis_text::Text;
use glyph_atlas::{Atlas, Header, REPLACEMENT};

#[path = "../../../crates/fonts/tests/common/mod.rs"]
mod common;

use common::{Made, Shape, part, program, square};

/// The header's length.
pub const HEAD: usize = 4;
/// The longest input. The seeds' fonts have up to 6 KiB.
pub const FONT_MAX: usize = HEAD + (16 << 10);
/// The most heap at once, in MiB: a renderer of 1 MiB, the pictures and outlines
/// of a few letters, and the font's.
pub const HEAP_MIB: u32 = 16;
/// The smallest size, in pixels.
const SIZE: u8 = 4;
/// The most steps of a check.
const DEAR: u64 = 1 << 19;
/// What a check may take past its steps: one letter's, and one span's of
/// characters.
const PAST: u64 = 0x11_0000 + 100 * aspis_fonts::limits::STEPS as u64;

/// What `font-file` reaches: each reason to refuse a file, and what one that is
/// taken has.
pub const FONT_KINDS: &[&str] = &[
    "too-dear-here",
    "taken",
    "monospaced",
    "proportional",
    "box",
    "curves",
    "overlaps",
    "empty-letter",
    "missing-letter",
    "picture",
    "outline",
    "collection",
    "compressed",
    "type-1",
    "not-a-font",
    "too-many-tables",
    "without-a-part",
    "broken-part",
    "no-outlines",
    "no-characters",
    "no-name",
    "bad-letter",
];

/// A refusal's name. **No input comes to the other two,** that a file is too long
/// and that its check takes too many steps: the longest input is shorter, and a
/// check is given up long before.
fn kind(refused: &Refused) -> &'static str {
    match refused {
        Refused::Collection => "collection",
        Refused::Compressed => "compressed",
        Refused::Type1 => "type-1",
        Refused::NotAFont => "not-a-font",
        Refused::TooManyTables => "too-many-tables",
        Refused::Without(_) => "without-a-part",
        Refused::Broken(_) => "broken-part",
        Refused::NoOutlines => "no-outlines",
        Refused::NoCharacters => "no-characters",
        Refused::NoName => "no-name",
        Refused::Letter(..) => "bad-letter",
        other => panic!("no input should come to this: {other:?}"),
    }
}

/// What a check of a file says. None if it was given up.
pub type Said = Option<Result<Checked, Refused>>;
/// A block as a catalog gives it. None if the font isn't there.
pub type Given = Option<Box<[u8]>>;
/// Files, lent to a catalog.
pub type Files<'a> = Catalog<&'a [u8]>;

/// What reads fonts: the library, or something with a fault.
#[derive(Clone, Copy)]
pub struct Reader {
    /// Checks a file, so many steps at a time.
    pub check: fn(&[u8], u32) -> Said,
    pub block: fn(&Files<'_>, u32, u32) -> Given,
}

/// `aspis-fonts`.
pub const LIBRARY: Reader = Reader { check, block };

fn check(file: &[u8], go: u32) -> Said {
    let tables = match Tables::open(file) {
        Ok(tables) => tables,
        Err(e) => return Some(Err(e)),
    };
    let mut check = Check::new(&tables);
    loop {
        let before = check.steps();
        let done = check.go(file, &tables, go);
        let took = check.steps() - before;
        assert!(took <= u64::from(go) + PAST, "{took} steps of {go}");
        match done {
            Ok(None) if check.steps() > DEAR => return None,
            Ok(None) => assert!(took > 0, "it stands still"),
            Ok(Some(checked)) => return Some(Ok(checked)),
            Err(e) => return Some(Err(e)),
        }
    }
}

fn block(files: &Files<'_>, serial: u32, block: u32) -> Given {
    files.block(serial, block)
}

/// The `font-file` target's entry.
pub fn font_file(data: &[u8]) {
    font_kinds(data);
}

/// The kinds an input reaches.
pub fn font_kinds(data: &[u8]) -> Vec<&'static str> {
    judge(LIBRARY, data)
}

/// Holds a reader to all of the above, and says which kinds the input reaches.
pub fn judge(reader: Reader, data: &[u8]) -> Vec<&'static str> {
    let (head, file) = data.split_at(data.len().min(HEAD));
    let octet = |i: usize| head.get(i).copied().unwrap_or(0);
    let mut kinds = BTreeSet::new();
    let whole = (reader.check)(file, DEAR as u32);
    let parts = (reader.check)(file, (u32::from(octet(3)) + 1) * 16);
    let (Some(whole), Some(parts)) = (whole, parts) else {
        return vec!["too-dear-here"];
    };
    assert_eq!(whole, parts, "it depends on the steps at a time");
    let checked = match whole {
        Ok(checked) => checked,
        Err(e) => {
            let said = e.to_string();
            assert!(said.starts_with("The ") && said.ends_with('.'), "{said:?}");
            return vec![kind(&e)];
        }
    };
    kinds.insert("taken");
    let about = checked.about;
    assert!(about.is_sound(), "{about:?}");
    kinds.insert(match about.monospaced {
        true => "monospaced",
        false => "proportional",
    });
    if about.cell.is_some() {
        kinds.insert("box");
    }
    let font = checked.font(file).expect("the file that was checked");
    // The other names lead nowhere.
    let mut files = Catalog::new(about.family, about.family, Vec::new());
    let serial = files.add(file, checked.clone(), false);
    let serial = serial.expect("the only font");
    let other = u32::from_be_bytes([0, 0, octet(1), octet(2)]) % (0x11_0000 / BLOCK);
    let blocks = [1, 2, 3, other];
    for number in blocks {
        letters(reader, &files, serial, number, &font, &mut kinds);
    }
    pictures(
        reader,
        &files,
        SIZE.saturating_add(octet(0)),
        other,
        &mut kinds,
    );
    kinds.into_iter().collect()
}

/// Holds a block to what the font says of each of its characters.
fn letters(
    reader: Reader,
    files: &Files<'_>,
    serial: u32,
    number: u32,
    font: &Font<'_>,
    kinds: &mut BTreeSet<&'static str>,
) {
    let about = files.fonts().list[0].about;
    let octets = (reader.block)(files, serial, number).expect("a block of a font that is there");
    let block = Block::open(octets, &about).expect("a sound block");
    let mut pieces: Vec<Piece> = Vec::new();
    for at in 0..BLOCK {
        let is = block.letter(at as usize);
        let glyph = char::from_u32(number * BLOCK + at).and_then(|c| font.glyph(c));
        let (Some(is), Some(glyph)) = (is, glyph) else {
            assert!(
                is.is_none() && glyph.is_none(),
                "{number}, {at}: one of two"
            );
            kinds.insert("missing-letter");
            continue;
        };
        let extent = font.outline(glyph, &mut pieces);
        let extent = extent.expect("a letter that the check has seen");
        assert_eq!(is.advance, font.advance(glyph), "{number}, {at}: its width");
        assert!(is.pieces().eq(pieces.iter().copied()), "{number}, {at}");
        assert_eq!(extent, Extent::of(is.pieces()), "{number}, {at}");
        if extent.curves > 0 {
            kinds.insert("curves");
        }
        if extent.overlaps {
            kinds.insert("overlaps");
        }
        if pieces.is_empty() {
            kinds.insert("empty-letter");
        }
    }
}

/// Draws a few letters, and holds each to what was said of it before.
fn pictures(
    reader: Reader,
    files: &Files<'_>,
    size: u8,
    other: u32,
    kinds: &mut BTreeSet<&'static str>,
) {
    let mut text = Text::new(console());
    assert!(text.set_fonts(files.fonts()), "fonts that aren't sound");
    let size = Num::from_raw(i32::from(size) << 12);
    let mut raster = Raster::new().expect("room for a renderer");
    let mut path = Path::new();
    let faces = [Generic::Mono, Generic::Sans].map(|generic| {
        let name = files.fonts().list[0].about.family;
        let ask = Ask {
            names: name.as_str(),
            ..Ask::generic(generic, size, 400)
        };
        text.face(&ask)
    });
    let shown = "aA#%\u{2588}".chars();
    let far = (0..4).filter_map(|i| char::from_u32(other * BLOCK + i));
    for letter in shown.chain(far) {
        for face in faces {
            bring(reader, files, &mut text, face, letter);
            let said = text.letter(face, letter);
            let mut pen = Pen::new(&mut raster, &mut path);
            match said.looks {
                Looks::Mask { reach, making } => {
                    assert!(making < work::LARGEST * work::UNIT, "{letter:?}: {making}");
                    let glyph = text.glyph(face, letter, &mut pen);
                    let glyph = glyph.expect("a picture that was said");
                    let (w, h) = (glyph.mask.width() as i32, glyph.mask.height() as i32);
                    let is = [-glyph.left, -glyph.above, w - glyph.left, h - glyph.above];
                    let want = [reach.x0, reach.y0, reach.x1, reach.y1];
                    assert_eq!(is, want, "{letter:?}: its place");
                    assert!(
                        pen.took() <= making,
                        "{letter:?}: {} of {making}",
                        pen.took()
                    );
                    kinds.insert("picture");
                }
                Looks::Nothing => {
                    assert!(text.glyph(face, letter, &mut pen).is_none(), "{letter:?}");
                }
                _ => {
                    kinds.insert("outline");
                }
            }
        }
    }
}

/// Asks for a letter until it is there.
fn bring(reader: Reader, files: &Files<'_>, text: &mut Text<'_>, face: Face, letter: char) {
    for _ in 0..8 {
        if !text.letter(face, letter).waits {
            return;
        }
        while let Some(wish) = text.wish() {
            let is = (reader.block)(files, wish.font, wish.block);
            assert!(text.answer(wish, is), "a block that isn't taken");
        }
    }
    panic!("{letter:?} never comes");
}

/// A console with one letter, for what shows before there is a font.
pub fn console() -> Console<'static> {
    static ATLAS: OnceLock<Vec<u8>> = OnceLock::new();
    let octets = ATLAS.get_or_init(|| {
        let header = Header {
            cell_width: 2,
            cell_height: 4,
            baseline: 3,
            glyph_count: 1,
        };
        let mut octets = header.to_bytes().to_vec();
        octets.extend(u32::from(REPLACEMENT).to_le_bytes());
        octets.extend([200; 8]);
        octets
    });
    let atlas = || Atlas::parse(octets).expect("an atlas");
    Console::new([atlas(), atlas(), atlas()]).expect("a console")
}

/// The fonts of the seeds and of the dictionary, all made by the tests of
/// `aspis-fonts`: none looks like one that anybody has.
pub fn fonts() -> Vec<(&'static str, Vec<u8>)> {
    let mut few = Made::plain("Plain");
    few.letters.truncate(12);
    let overlaps = vec![square(0, 0, 500), square(200, 200, 600)];
    let round = vec![vec![
        (100, 0, true),
        (0, 300, false),
        (300, 700, true),
        (600, 300, false),
    ]];
    let parts = Made::with(
        "Parts",
        vec![
            ('a', Shape::Dots(overlaps)),
            ('A', Shape::Dots(round)),
            (
                'b',
                Shape::Parts([part(1, 3, 4, true), part(2, 30, 4, false)].concat()),
            ),
            ('c', Shape::Parts(part(3, 100, 100, false))),
            (' ', Shape::Empty),
        ],
    );
    let mut drawn = Made::with(
        "Drawn",
        vec![(
            'a',
            Shape::Program(program(&[
                (&[1, 2, 3, 4], &[18]),
                (&[1, 2], &[20, 0xaa]),
                (&[10], &[4]),
                (&[1, 2, 3, 4, 5, 6, 7, 8], &[31]),
                (&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11], &[12, 37]),
                (&[-107], &[29]),
                (&[], &[14]),
            ])),
        )],
    );
    drawn.shared = vec![program(&[(&[100, 200, 300, 400], &[5, 11])])];
    let looped = Made::with("Looped", vec![('a', Shape::Parts(part(1, 0, 0, false)))]);
    let far = Made::with("Far", vec![('a', Shape::Dots(vec![square(4_500, 0, 9)]))]);
    let mut many: Vec<u8> = vec![0, 1, 0, 0, 0, 65];
    many.resize(12 + 65 * 16, 0);
    let without = |gone: &'static [u8; 4]| {
        let mut file = few.file();
        let at = file.windows(4).position(|w| w == gone).expect("a table");
        file[at..at + 4].copy_from_slice(b"gone");
        file
    };
    let broken = few.file_with(&|name, octets| {
        if name == b"maxp" {
            octets.truncate(3);
        }
    });
    // No span of characters, and a name that is empty.
    let mute = few.file_with(&|name, octets| {
        if name == b"cmap" {
            octets.truncate(4);
            octets[2..4].fill(0);
        }
    });
    let nameless = few.file_with(&|name, octets| {
        if name == b"name" {
            octets[2..4].fill(0);
        }
    });
    // Many letters that are each made of eight parts with many points.
    let dots: Vec<_> = (0..500).map(|i| (i % 7 * 90, i % 5 * 150, true)).collect();
    let mut dear = Made::with("Dear", vec![('a', Shape::Dots(vec![dots]))]);
    for character in '\u{100}'..='\u{140}' {
        let mut parts: Vec<Vec<u8>> = (0..8).map(|i| part(1, i, 0, i < 7)).collect();
        dear.letters.push(common::Letter {
            character,
            advance: 600,
            shape: Shape::Parts(parts.drain(..).flatten().collect()),
        });
    }
    vec![
        ("plain", Made::plain("Plain").file()),
        ("few", few.file()),
        ("parts", parts.file()),
        ("drawn", drawn.file()),
        ("looped", looped.file()),
        ("far", far.file()),
        ("many-tables", many),
        ("without-hmtx", without(b"hmtx")),
        ("without-glyf", without(b"glyf")),
        ("broken-maxp", broken),
        ("dear", dear.file()),
        ("mute", mute),
        ("nameless", nameless),
        ("collection", b"ttcf\0\x01\0\0".to_vec()),
        ("web-font", b"wOF2\0\x01\0\0".to_vec()),
        ("type-1", b"%!PS-AdobeFont-1.0: Made".to_vec()),
        ("noise", b"no font at all".to_vec()),
    ]
}

/// `font-file`'s seeds.
pub fn font_seeds() -> Vec<(String, Vec<u8>)> {
    // 15 pixels, the block of U+2588, and 16 steps at a time.
    let head = [11, 0x01, 0x2c, 0];
    let seed = |head: [u8; HEAD], file: &[u8]| [&head[..], file].concat();
    let fonts = fonts();
    let mut out: Vec<(String, Vec<u8>)> = fonts
        .iter()
        .map(|(name, file)| ((*name).to_owned(), seed(head, file)))
        .collect();
    out.push(("empty".into(), Vec::new()));
    // Larger than any picture, so its letters are outlines.
    out.push(("large".into(), seed([200, 0, 2, 255], &fonts[0].1)));
    out.push(("small".into(), seed([0, 0, 2, 255], &fonts[2].1)));
    let cut = &fonts[2].1[..fonts[2].1.len() / 2];
    out.push(("cut-off".into(), seed(head, cut)));
    out
}
