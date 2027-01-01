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
use std::sync::Mutex;

use aspis_fonts::{Catalog, Checked, info::Name, shipped};
use aspis_raster::{Num, Path, Raster};
use aspis_svg::{Ask, Console, Generic, Glyphs, Letters, Pen};
use aspis_text::{Text, limits::CELL};
use glyph_atlas::Atlas;

use crate::ppm::Ppm;
use crate::screen_text::{Line, OF_DM, Reader};
use crate::{build_dir, fonts};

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
type Made = Vec<((u32, bool), &'static Reader)>;

/// The letters of dm's windows in a run with these kernel arguments, regular and
/// bold. They are made once.
pub fn of_dm(args: &str) -> Result<&'static Reader, String> {
    static MADE: Mutex<Made> = Mutex::new(Vec::new());
    let mut args = args.split_whitespace();
    let bare = args.clone().any(|a| a == NO_FONTS);
    let size = args.find_map(|a| a.strip_prefix(SIZE));
    let size = size.map_or(Ok(DMS), |n| n.parse().map_err(|_| "a size that is none"))?;
    let mut made = MADE.lock().map_err(|_| "the letters weren't made")?;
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

/// Every line that dm's windows show in a picture of a run with these kernel arguments.
/// Its own pad has a fixed size, and no larger letters than dm begins with
/// (`aspis_dm::look::Sizes::pad`).
pub fn lines_of_dm(args: &str, picture: &Ppm) -> Result<Vec<Line>, String> {
    let letters = of_dm(args)?;
    let mut lines = letters.find(picture, &OF_DM);
    if letters.cell.0 > of_dm("")?.cell.0 {
        let bare = args.split_whitespace().find(|a| *a == NO_FONTS);
        lines.extend(of_dm(bare.unwrap_or(""))?.find(picture, &OF_DM));
    }
    Ok(lines)
}

/// The letters of `monospace` at this size in pixels, regular or bold, from these
/// of [`shipped::FILES`]: ASCII and what else is in `more`. **At the sizes that are
/// read no letter of Noto Sans Mono touches the cell beside its own.**
pub fn reader(files: &[&str], size: u32, weight: u16, more: &str) -> Result<Reader, String> {
    let name = |text: &str| Name::new(text).ok_or(format!("{text}: no name"));
    let fallbacks = shipped::FALLBACKS.iter().map(|text| name(text));
    let fallbacks = fallbacks.collect::<Result<Vec<_>, _>>()?;
    let mut catalog = Catalog::new(name(shipped::MONO)?, name(shipped::SANS)?, fallbacks);
    for (name, octets) in fonts::data() {
        if files.contains(&name) {
            let checked = Checked::new(&octets).map_err(|e| format!("{name}: {e:?}"))?;
            let added = catalog.add(octets, checked, true);
            added.map_err(|e| format!("{name}: {e:?}"))?;
        }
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
    if !files.is_empty() && !text.set_fonts(catalog.fonts()) {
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
