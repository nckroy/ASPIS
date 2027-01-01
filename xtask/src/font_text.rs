// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reads the text of windows from a picture of the screen, with letters drawn
//! here from the font files that are in the image (C44a). The font service and
//! Display SVG draw them on the node with the same libraries, from what they read
//! while it runs. So a text that reads right shows that the files got there, and
//! that every pixel of every letter is what it has to be.
//!
//! Without a file the letters are those that stand in as long as there is no font:
//! the console's, in the cells of the font's size.

use std::fs;
use std::sync::{Mutex, OnceLock};

use aspis_fonts::{Catalog, Checked, info::Name, shipped};
use aspis_raster::{Num, Path, Raster};
use aspis_svg::{Ask, Console, Generic, Glyphs, Letters, Pen};
use aspis_text::{Text, limits::CELL};
use glyph_atlas::Atlas;

use crate::ppm::Ppm;
use crate::screen_text::{Line, OF_DM, Reader};
use crate::{build_dir, fonts};

#[path = "../../crates/fonts/tests/common/mod.rs"]
pub mod made;
use made::{Made, Shape, square};

/// What a text has where the letter on the screen is the font's U+FFFD, which
/// stands for one that isn't there. The runs show no such square of their own.
pub const REPLACED: char = '\u{25a1}';

/// The kernel arguments that say how large dm's letters are, which `--letters` of
/// `cargo xtask run` gives, and that the font service has no file.
pub const SIZE: &str = "root.dm.letters=";
pub const NO_FONTS: &str = "root.fonts.lacks=all";
/// `aspis_dm::look::SIZE`. A test compares the two.
const DMS: u32 = 15;
/// What dm and the programs in its windows show beside ASCII.
const BESIDE: &str = "\u{3b2}\u{2026}\u{a9}";

/// Letters that were made, by their size and whether there is no font.
type Ready = Vec<((u32, bool), &'static Reader)>;

/// The letters of dm's windows in a run with these kernel arguments, regular and
/// bold. They are made once.
pub fn of_dm(args: &str) -> Result<&'static Reader, String> {
    static READY: Mutex<Ready> = Mutex::new(Vec::new());
    let mut args = args.split_whitespace();
    let bare = args.clone().any(|a| a == NO_FONTS);
    let size = args.find_map(|a| a.strip_prefix(SIZE));
    let size = size.map_or(Ok(DMS), |n| n.parse().map_err(|_| "a size that is none"))?;
    let mut made = READY.lock().map_err(|_| "the letters weren't made")?;
    if let Some((_, reader)) = made.iter().find(|(of, _)| *of == (size, bare)) {
        return Ok(reader);
    }
    let reader = match bare {
        true => reader(&[], size, 400, BESIDE)?,
        false => {
            let of = |weight| reader(&shipped::FILES, size, weight, BESIDE);
            of(400)?.with(of(700)?)?
        }
    };
    let reader = &*Box::leak(Box::new(reader));
    made.push(((size, bare), reader));
    Ok(reader)
}

/// Every line that dm's windows show in a picture of a run with these kernel arguments,
/// also in the letters of a test's own font ([`lines_of_tests`]).
/// Its own pad has a fixed size, and no larger letters than dm begins with
/// (`aspis_dm::look::Sizes::pad`).
pub fn lines_of_dm(args: &str, picture: &Ppm) -> Result<Vec<Line>, String> {
    let letters = of_dm(args)?;
    let mut lines = letters.find(picture, &OF_DM);
    if letters.cell.0 > of_dm("")?.cell.0 {
        let bare = args.split_whitespace().find(|a| *a == NO_FONTS);
        lines.extend(of_dm(bare.unwrap_or(""))?.find(picture, &OF_DM));
    }
    lines.extend(lines_of_tests(args, picture)?);
    Ok(lines)
}

/// The letters of dm's windows in one weight alone, at the size that they begin with:
/// for whoever asks which weight a line has ([`of_dm`] reads both).
pub fn in_weight(bold: bool) -> Result<&'static Reader, String> {
    static READY: OnceLock<Result<[Reader; 2], String>> = OnceLock::new();
    let both = READY.get_or_init(|| {
        let of = |weight| reader(&shipped::FILES, DMS, weight, BESIDE);
        Ok([of(400)?, of(700)?])
    });
    let both = both.as_ref().map_err(Clone::clone)?;
    Ok(&both[usize::from(bold)])
}

/// The fonts that the boot test makes, so that no build has ever seen them: the file,
/// whether their letters are turned around, and what the lines that are read with them
/// begin with. Both are the same family and weight, so the second takes the first
/// one's place. `programs/dm/src/planted.rs` names the family in a document.
pub const MADE: [(&str, bool, &str); 2] = [
    ("blocks.ttf", false, "[blocks] "),
    ("turned.ttf", true, "[turned] "),
];
const FAMILY: &str = "Blocks";
/// The kernel argument that has dm show a text in that family.
pub const SAMPLE: &str = "root.dm.sample=1";

/// A font in which each letter is its number: a block for each bit that is set, in
/// two columns of four, below a bar that says where the letter is and which of the two
/// fonts it is of. Its letters are as wide as Noto Sans Mono's, and like none of them.
fn blocks(turned: bool) -> Vec<u8> {
    let mut font = Made::plain(FAMILY);
    for letter in &mut font.letters {
        letter.advance = 600;
        let c = letter.character;
        if !('!'..='~').contains(&c) {
            continue;
        }
        let bits = (0..7).filter(|bit| c as u32 & 1 << bit != 0);
        let at = |bit: i16| {
            let bit = if turned { 7 - bit } else { bit };
            (60 + bit % 2 * 260, bit / 2 * 200 - 100)
        };
        let wide = if turned { 160 } else { 420 };
        let corners = [(60, 700), (60, 790), (60 + wide, 790), (60 + wide, 700)];
        let bar = corners.map(|(x, y)| (x, y, true)).to_vec();
        let blocks = bits.map(at).map(|(x, y)| square(x, y, 160));
        letter.shape = Shape::Dots(blocks.chain([bar]).collect());
    }
    font.file()
}

/// What `cargo xtask fonts` is asked, with the files of [`MADE`] in `dir`, where they
/// are made if it is to add them.
pub fn makes(asks: &[String], dir: &std::path::Path) -> Result<Vec<String>, String> {
    let adds = asks.first().is_some_and(|what| what == "add");
    let of = |name: &String| {
        let Some((_, turned, _)) = MADE.iter().find(|(file, ..)| file == name) else {
            return Ok(name.clone());
        };
        if !adds {
            return Ok(name.clone());
        }
        let file = dir.join(name);
        fs::write(&file, blocks(*turned)).map_err(|e| format!("{}: {e}", file.display()))?;
        Ok(file.display().to_string())
    };
    asks.iter().map(of).collect()
}

/// What a picture shows in the letters of [`MADE`], in a run that shows them. Each
/// line begins with its font's mark, and what stands far from it in the same row, as
/// the three parts of dm's bar do, is a line of its own.
pub fn lines_of_tests(args: &str, picture: &Ppm) -> Result<Vec<Line>, String> {
    let mut all = Vec::new();
    for (mark, letters) in of_tests(args)? {
        for line in letters.find(picture, &OF_DM) {
            let parts = line.text.split(FAR).filter(|part| !part.trim().is_empty());
            all.extend(parts.map(|part| Line {
                text: format!("{mark}{}", part.trim_start()),
                ..line.clone()
            }));
        }
    }
    Ok(all)
}
const FAR: &str = "        ";

/// The letters of [`MADE`] in a run that shows them, regular: a font has one weight.
fn of_tests(args: &str) -> Result<&'static [(&'static str, Reader)], String> {
    static LETTERS: OnceLock<Result<Vec<(&str, Reader)>, String>> = OnceLock::new();
    if !args.split_whitespace().any(|a| a == SAMPLE) {
        return Ok(&[]);
    }
    let all = LETTERS.get_or_init(|| {
        let of = |(_, turned, mark)| {
            Ok((
                mark,
                drawn(FAMILY, vec![("", blocks(turned))], DMS, 400, "")?,
            ))
        };
        MADE.map(of).into_iter().collect()
    });
    all.as_deref().map_err(Clone::clone)
}

/// The letters of `monospace` at this size in pixels, regular or bold, from these
/// of [`shipped::FILES`]: ASCII and what else is in `more`. **At the sizes that are
/// read no letter of Noto Sans Mono touches the cell beside its own.**
pub fn reader(files: &[&str], size: u32, weight: u16, more: &str) -> Result<Reader, String> {
    let mut all = fonts::data();
    all.retain(|(name, _)| files.contains(name));
    drawn(shipped::MONO, all, size, weight, more)
}

/// The same with these files, where `mono` is the family of windows.
fn drawn(
    mono: &str,
    files: Vec<fonts::Data>,
    size: u32,
    weight: u16,
    more: &str,
) -> Result<Reader, String> {
    let name = |text: &str| Name::new(text).ok_or(format!("{text}: no name"));
    let fallbacks = shipped::FALLBACKS.iter().map(|text| name(text));
    let fallbacks = fallbacks.collect::<Result<Vec<_>, _>>()?;
    let mut catalog = Catalog::new(name(mono)?, name(shipped::SANS)?, fallbacks);
    let has_fonts = !files.is_empty();
    for (name, octets) in files {
        let checked = Checked::new(&octets).map_err(|e| format!("{name}: {e:?}"))?;
        let added = catalog.add(octets, checked, true);
        added.map_err(|e| format!("{name}: {e:?}"))?;
    }
    let atlases = ["16", "24", "32"].map(|height| {
        let path = build_dir().join(format!("atlas/atlas-{height}.bin"));
        fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    });
    let mut parsed = vec![];
    for atlas in &atlases {
        let octets = atlas.as_ref().map_err(Clone::clone)?;
        parsed.push(Atlas::parse(octets).map_err(|e| format!("an atlas: {e:?}"))?);
    }
    let console = <[_; 3]>::try_from(parsed).ok().and_then(Console::new);
    let mut text = Text::new(console.ok_or("the console's cells are too large")?);
    if has_fonts && !text.set_fonts(catalog.fonts()) {
        return Err("the fonts aren't within the limits".into());
    }

    let whole = Num::whole(size as i32).map_err(|_| "a size that is too large")?;
    let ask = Ask::generic(Generic::Mono, whole, weight);
    let face = text.face(&ask);
    let pixels = |n: Num| (n.raw() >> 12) as usize;
    let above = pixels(text.line(face).ascent) as i32;
    let high = (i64::from(size) * CELL.0 + CELL.1 / 2) / CELL.1;
    let cell = (pixels(text.letter(face, ' ').advance), high as usize);
    let mut raster = Raster::new().map_err(|e| format!("{e:?}"))?;
    let mut path = Path::new();
    let mut letters = vec![];
    let read = (' '..='~').chain([char::REPLACEMENT_CHARACTER]);
    for letter in read.chain(more.chars().filter(|c| !c.is_ascii())) {
        while text.letter(face, letter).waits {
            while let Some(wish) = text.wish() {
                let octets = catalog.block(wish.font, wish.block);
                text.answer(wish, octets);
            }
        }
        let mut ink = vec![0; cell.0 * cell.1];
        let mut pen = Pen::new(&mut raster, &mut path);
        if let Some(glyph) = text.glyph(face, letter, &mut pen) {
            for y in 0..glyph.mask.height() {
                for (x, cover) in (0..).zip(glyph.mask.row(y)) {
                    let (x, y) = (x - glyph.left, y as i32 + above - glyph.above);
                    let inside = (0..cell.0 as i32).contains(&x) && (0..high as i32).contains(&y);
                    match inside {
                        true => ink[y as usize * cell.0 + x as usize] = *cover,
                        false if *cover == 0 => {}
                        false => return Err(format!("{letter:?} leaves its cell")),
                    }
                }
            }
        }
        letters.push((
            match letter {
                char::REPLACEMENT_CHARACTER => REPLACED,
                other => other,
            },
            ink,
        ));
    }
    Ok(Reader::of(cell, letters))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen_text::testing::{Canvas, INK};

    /// A letter of dm's in one weight is no other letter in the other one, at any size
    /// that a row has.
    #[test]
    fn no_letter_of_dms_looks_like_another() {
        assert_eq!(DMS, aspis_dm::look::SIZE as u32);
        for (args, cell) in [
            ("test.boot", (9, 19)),
            ("root.dm.letters=20 test.boot", (12, 25)),
            ("root.fonts.lacks=all", (9, 19)),
        ] {
            let reader = of_dm(args).unwrap();
            assert_eq!(reader.cell, cell, "{args}");
            assert_eq!(reader.look_alike(), [], "{args}");
            assert!(std::ptr::eq(reader, of_dm(args).unwrap()));
        }
        assert!(of_dm("root.dm.letters=large").is_err());
    }

    /// A test's own letters read as themselves, and no line of theirs reads as
    /// Noto's or the other way round.
    #[test]
    fn a_tests_letters_are_like_no_other() {
        assert!(of_tests("root.dm.letters=15").unwrap().is_empty());
        let [blocks, turned] = of_tests(&format!("a.b=1 {SAMPLE}")).unwrap() else {
            panic!("there are two");
        };
        let noto = of_dm("").unwrap();
        let readers = [&blocks.1, &turned.1, noto];
        let ground = [0xff, 0xff, 0xe6];
        // Every letter, in rows that touch each other, as in a window.
        let all: Vec<char> = (' '..='~').collect();
        let rows: Vec<String> = all
            .chunks(19)
            .map(|c| format!("$ {}", c.iter().collect::<String>()))
            .collect();
        for (n, r) in readers.iter().enumerate() {
            assert_eq!(r.cell, (9, 19), "{n}");
            assert_eq!(r.look_alike(), [], "{n}");
            let mut canvas = Canvas::new(600, 130, ground);
            for (y, row) in rows.iter().enumerate() {
                canvas.write(r, (20, 5 + 19 * y), row, ground, 0);
            }
            let picture = canvas.picture();
            for (m, other) in readers.iter().enumerate() {
                let found = other.find(&picture, &[(ground, INK)]);
                let found: Vec<&str> = found.iter().map(|line| line.text.trim_end()).collect();
                match n == m {
                    true => {
                        assert_eq!(found, rows.iter().map(|r| r.trim_end()).collect::<Vec<_>>())
                    }
                    // A dot of one may look like a dot of the other one.
                    false => assert!(found.iter().all(|t| t.len() < 3), "{n} {m} {found:?}"),
                }
            }
        }
        let planted = include_str!("../../programs/dm/src/planted.rs");
        assert!(planted.contains(&format!("const FAMILY: &str = {FAMILY:?};")));
    }

    /// Every letter that the runs show reads as itself, with a font and before it,
    /// and none reads as one of another kind.
    #[test]
    fn each_letter_reads_as_itself() {
        let ground = [0x10, 0x40, 0x20];
        let more: String = crate::screens::PAGES.concat().concat();
        let all: String = (' '..='~').chain(more.chars()).collect();
        let count = all.chars().count();
        let of = |files: &[&str], weight| reader(files, 15, weight, &more).unwrap();
        let bold = of(&shipped::FILES, 700);
        let readers = [of(&shipped::FILES, 400), of(&[], 400), bold];
        let same = |is: &str| is.chars().zip(all.chars()).filter(|(a, b)| a == b).count();
        let shown = |r: &Reader| {
            assert_eq!(r.cell, (9, 19));
            let mut canvas = Canvas::new(9 * count, 19, ground);
            canvas.write(r, (0, 0), &all, ground, 0);
            canvas.picture()
        };
        let read = |r: &Reader, p: &crate::ppm::Ppm| r.row(p, (ground, INK), (0, 0), count);
        for (n, r) in readers.iter().enumerate() {
            let p = shown(r);
            let is = same(&read(r, &p));
            // The letters that are in the programs are few.
            assert!(is == count || (n == 1 && is > 100), "{n}: {is} of {count}");
            let others = readers.iter().enumerate().filter(|(m, _)| *m != n);
            for (_, other) in others {
                // Spaces, and what no font has twice.
                let is = same(&read(other, &p));
                assert!(is < count / 3, "{n}: {is} of {count}");
            }
        }
        // Without the regular font the bold one is the nearest.
        let without = of(&shipped::FILES[1..], 400);
        assert_eq!(same(&read(&without, &shown(&readers[2]))), count);
    }
}
