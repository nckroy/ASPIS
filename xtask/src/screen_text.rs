// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reads the text of the kernel's console from a picture of the screen
//! (`ppm.rs`), with the letters that the build drew for the kernel
//! (`build/atlas`). A cell counts as a letter only if every one of its pixels
//! is the kernel's, so what is cut off or drawn over isn't read.

use crate::{build_dir, ppm::Ppm};
use glyph_atlas::Atlas;
use std::{collections::HashMap, fs};

/// The colors that text is drawn in: `kernel/src/console.rs`'s `TEXT`,
/// `WARNING` and `DIM`.
const INKS: [[u8; 3]; 3] = [[0xd8, 0xde, 0xe9], [0xe8, 0xa8, 0x38], [0x8a, 0x94, 0xa6]];

/// What stands for a cell that shows no letter.
pub const UNREADABLE: char = '\u{fffd}';

/// The letters of one size.
pub struct Reader {
    /// A cell's width and height in pixels.
    pub cell: (usize, usize),
    /// Each character, and how much of each pixel its ink covers.
    glyphs: Vec<(char, Vec<u8>)>,
}

impl Reader {
    /// The letters of an atlas file.
    pub fn new(file: &[u8]) -> Result<Reader, String> {
        let atlas = Atlas::parse(file).map_err(|e| e.to_string())?;
        let (w, h) = (atlas.cell_width(), atlas.cell_height());
        Ok(Reader {
            cell: (w.into(), h.into()),
            glyphs: atlas.iter().map(|(c, ink)| (c, ink.to_vec())).collect(),
        })
    }

    /// The letters that the kernel takes on a screen less than 1280 pixels
    /// wide, as every tested one is.
    pub fn built() -> Result<Reader, String> {
        let path = build_dir().join("atlas/atlas-16.bin");
        let file = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Reader::new(&file).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The text of each row of cells on the background `on`, the first of
    /// which starts at the pixel row `top`, without the spaces at its end.
    pub fn rows(&self, p: &Ppm, on: [u8; 3], top: usize) -> Vec<String> {
        let (w, h) = self.cell;
        // What each letter looks like. Two may look the same, as a space and a
        // no-break space do: the one with the lower number counts.
        let mut looks = HashMap::new();
        for (c, ink) in &self.glyphs {
            for color in INKS {
                let cell: Vec<_> = ink.iter().map(|&t| blend(on, color, t)).collect();
                looks.entry(cell).or_insert(*c);
            }
        }
        let read = |x: usize, y: usize| {
            let pixels = (y..y + h).flat_map(|y| &p.row(y)[x..x + w]);
            let cell: Vec<_> = pixels.copied().collect();
            looks.get(&cell).copied().unwrap_or(UNREADABLE)
        };
        let row = |i: usize| {
            let text: String = (0..p.width / w).map(|c| read(c * w, top + i * h)).collect();
            text.trim_end().to_string()
        };
        (0..p.height.saturating_sub(top) / h).map(row).collect()
    }
}

/// `t` parts in 255 of `to`, and the rest of `from`: `kernel/src/console.rs`'s
/// `blend`.
fn blend(from: [u8; 3], to: [u8; 3], t: u8) -> [u8; 3] {
    let t = u32::from(t);
    let mix = |i: usize| ((u32::from(from[i]) * (255 - t) + u32::from(to[i]) * t) / 255) as u8;
    [mix(0), mix(1), mix(2)]
}

/// Made-up letters and pictures, for the tests here and in `notice.rs`.
#[cfg(test)]
pub mod testing {
    use super::*;
    use glyph_atlas::Header;

    /// An atlas of 4x6 pixels a letter, with each letter's number in its
    /// pixels. U+00A0 looks like a space.
    pub fn letters() -> Reader {
        let chars: Vec<char> = (' '..='~').chain(['\u{a0}', 'β', UNREADABLE]).collect();
        let header = Header {
            cell_width: 4,
            cell_height: 6,
            baseline: 5,
            glyph_count: chars.len() as u32,
        };
        let mut file = header.to_bytes().to_vec();
        file.extend(chars.iter().flat_map(|c| (*c as u32).to_le_bytes()));
        for c in chars {
            let n = if matches!(c, ' ' | '\u{a0}') {
                0
            } else {
                c as u32
            };
            let ink = |i: u32| if i < 16 && n >> i & 1 == 1 { 255 } else { 0 };
            file.extend((0..24).map(|i| if n != 0 && i == 20 { 100 } else { ink(i) }));
        }
        Reader::new(&file).unwrap()
    }

    /// A picture in the making.
    pub struct Canvas {
        pub width: usize,
        pub height: usize,
        pub pixels: Vec<[u8; 3]>,
    }

    impl Canvas {
        pub fn new(width: usize, height: usize, color: [u8; 3]) -> Canvas {
            Canvas {
                width,
                height,
                pixels: vec![color; width * height],
            }
        }

        pub fn fill(&mut self, rows: std::ops::Range<usize>, color: [u8; 3]) {
            self.pixels[rows.start * self.width..rows.end * self.width].fill(color);
        }

        /// Writes `text` from the pixel (`x`, `y`) on, as the kernel does.
        pub fn write(
            &mut self,
            r: &Reader,
            (x, y): (usize, usize),
            text: &str,
            on: [u8; 3],
            ink: usize,
        ) {
            let (w, h) = r.cell;
            for (i, c) in text.chars().enumerate() {
                let (_, glyph) = r.glyphs.iter().find(|(of, _)| *of == c).unwrap();
                for (at, t) in glyph.iter().enumerate() {
                    let (px, py) = (x + i * w + at % w, y + at / w);
                    assert!(px < self.width && at / w < h);
                    self.pixels[py * self.width + px] = blend(on, INKS[ink], *t);
                }
            }
        }

        pub fn picture(&self) -> Ppm {
            let mut file = format!("P6\n{} {}\n255\n", self.width, self.height).into_bytes();
            file.extend(self.pixels.iter().flatten());
            Ppm::parse(&file).unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Canvas, letters};
    use super::*;

    const DARK: [u8; 3] = [0x14, 0x18, 0x1f];
    const RED: [u8; 3] = [0x7a, 0x1c, 0x1c];

    #[test]
    fn what_was_written_is_read() {
        let r = letters();
        // Neither side is a whole number of cells.
        let mut c = Canvas::new(43, 34, DARK);
        c.write(&r, (0, 0), "ab β, ~", DARK, 0);
        c.write(&r, (8, 12), "warn", DARK, 1);
        c.write(&r, (0, 24), "dim\u{a0}x", DARK, 2);
        let read = r.rows(&c.picture(), DARK, 0);
        assert_eq!(read, ["ab β, ~", "", "  warn", "", "dim x"]);
        // From further down, and on another background.
        assert_eq!(r.rows(&c.picture(), DARK, 12), ["  warn", "", "dim x"]);
        assert!(r.rows(&c.picture(), DARK, 40).is_empty());
        let none: String = std::iter::repeat_n(UNREADABLE, 10).collect();
        assert_eq!(r.rows(&c.picture(), RED, 0)[1], none);
    }

    #[test]
    fn one_wrong_pixel_makes_a_letter_unreadable() {
        let r = letters();
        let mut c = Canvas::new(40, 6, DARK);
        c.write(&r, (0, 0), "abc", DARK, 0);
        for at in [4, 7, 5 * 40 + 4] {
            let before = c.pixels[at];
            c.pixels[at] = [1, 2, 3];
            assert_eq!(r.rows(&c.picture(), DARK, 0), ["a\u{fffd}c"], "{at}");
            c.pixels[at] = before;
        }
        assert_eq!(r.rows(&c.picture(), DARK, 0), ["abc"]);
        // Half a row too low.
        c = Canvas::new(40, 12, DARK);
        c.write(&r, (0, 3), "abc", DARK, 0);
        assert_ne!(r.rows(&c.picture(), DARK, 0)[0], "abc");
        assert_eq!(r.rows(&c.picture(), DARK, 3), ["abc"]);
    }

    #[test]
    fn a_file_that_is_no_atlas_is_refused() {
        assert!(Reader::new(b"").is_err());
        assert!(Reader::new(b"ASPISGLA").is_err());
    }
}
