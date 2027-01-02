// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reads the text of the kernel's console, or of windows, from a picture of
//! the screen (`ppm.rs`), with the letters of `font_text.rs`, or with those that
//! the build drew for the kernel
//! (`build/atlas`). A cell counts as a letter only if every one of its pixels
//! is the kernel's, so what is cut off or drawn over isn't read.

use crate::{build_dir, ppm::Ppm};
use glyph_atlas::Atlas;
use std::{collections::HashMap, fs};

/// The colors that text is drawn in: `kernel/src/console.rs`'s `TEXT`,
/// `WARNING` and `DIM`.
const INKS: [[u8; 3]; 3] = [[0xd8, 0xde, 0xe9], [0xe8, 0xa8, 0x38], [0x8a, 0x94, 0xa6]];

/// A color as a picture has it.
type Rgb = [u8; 3];

/// The grounds and the inks of dm's texts (C46a; `crates/dm/src/look.rs`): black
/// on the pale color of each pair, white on the dark one, and black on its own pad
/// and in the boxes there.
pub const OF_DM: [(Rgb, Rgb); 10] = [
    ([0xf0, 0xf0, 0xaa], BLACK),
    ([0xf0, 0xff, 0xbe], BLACK),
    ([0xff, 0xf0, 0xb4], BLACK),
    ([0xff, 0xff, 0xe6], BLACK),
    ([0x96, 0x5a, 0x00], WHITE),
    ([0x1e, 0x9b, 0x00], WHITE),
    ([0xd2, 0x14, 0x00], WHITE),
    ([0x3c, 0x3c, 0xc8], WHITE),
    ([0xec, 0xd9, 0x8f], BLACK),
    ([0xd9, 0xc4, 0x78], BLACK),
];
const BLACK: Rgb = [0; 3];
const WHITE: Rgb = [0xff; 3];

/// A line of text that was found somewhere in a picture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// The corner of its first letter's cell.
    pub at: (usize, usize),
    /// Its ground.
    pub on: Rgb,
    pub text: String,
}

/// What stands for a cell that shows no letter.
pub const UNREADABLE: char = '\u{fffd}';

/// The pixels of a cell, and its letter.
type Looks = HashMap<Vec<[u8; 3]>, char>;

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

    /// Letters in cells of this size, each with how much of each pixel of its cell
    /// it covers.
    pub fn of(cell: (usize, usize), glyphs: Vec<(char, Vec<u8>)>) -> Reader {
        Reader { cell, glyphs }
    }

    /// These letters and those of `other`, whose cells are as large.
    pub fn with(mut self, other: Reader) -> Result<Reader, String> {
        if self.cell != other.cell {
            return Err(format!("cells of {:?} and {:?}", self.cell, other.cell));
        }
        self.glyphs.extend(other.glyphs);
        Ok(self)
    }

    /// Two letters that have one look, but for those that are blank.
    #[cfg(test)]
    pub fn look_alike(&self) -> Vec<(char, char)> {
        let mut seen: HashMap<&[u8], char> = HashMap::new();
        let inked = self.glyphs.iter().filter(|g| g.1.iter().any(|t| *t > 0));
        let alike = inked.filter_map(|(c, ink)| Some((seen.insert(ink, *c)?, *c)));
        alike.filter(|(a, b)| a != b).collect()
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
        let looks = self.looks(on, &INKS);
        let row = |i: usize| self.read(p, &looks, (0, top + i * h), p.width / w);
        (0..p.height.saturating_sub(top) / h).map(row).collect()
    }

    /// The text of one row in this color, whose first letter's cell has its
    /// corner at `at`, up to so many letters.
    pub fn row(
        &self,
        p: &Ppm,
        (on, ink): ([u8; 3], [u8; 3]),
        at: (usize, usize),
        letters: usize,
    ) -> String {
        self.read(p, &self.looks(on, &[ink]), at, letters)
    }

    /// Every line of text in these colors, wherever it is, from the top left to
    /// the bottom right. A line has one ground and ends where a cell of it shows
    /// no letter, so a window's edge ends it, and so does the text cursor. The
    /// spaces around it don't count.
    ///
    /// Some letter's part may look like another letter. So of two lines that lie
    /// on each other the one with more letters counts.
    pub fn find(&self, p: &Ppm, colors: &[(Rgb, Rgb)]) -> Vec<Line> {
        let mut all: Vec<Line> = colors
            .iter()
            .flat_map(|&(on, ink)| self.in_colors(p, on, ink))
            .collect();
        let letters = |l: &Line| l.text.chars().filter(|c| *c != ' ').count();
        all.sort_by_key(|l| (std::cmp::Reverse(letters(l)), l.at.1, l.at.0));
        let (w, h) = self.cell;
        let on_each_other = |a: &Line, b: &Line| {
            let end = |l: &Line| l.at.0 + l.text.chars().count() * w;
            a.at.1.abs_diff(b.at.1) < h && a.at.0 < end(b) && b.at.0 < end(a)
        };
        let mut found: Vec<Line> = Vec::new();
        for line in all {
            if !found.iter().any(|f| on_each_other(f, &line)) {
                found.push(line);
            }
        }
        found.sort_by_key(|l| (l.at.1, l.at.0));
        found
    }

    /// Every run of cells with letters in one pair of colors, at each place where
    /// a cell may begin. It compares sums over a cell's pixels, which move along
    /// with it, and reads what looks right again.
    fn in_colors(&self, p: &Ppm, on: Rgb, ink: Rgb) -> Vec<Line> {
        const DOWN: u64 = 0x9e37_79b9_7f4a_7c15;
        const RIGHT: u64 = 0xc2b2_ae3d_27d4_eb4f;
        let (w, h) = self.cell;
        if p.width < w || p.height < h {
            return Vec::new();
        }
        let power = |of: u64, n: usize| (0..n).fold(1u64, |all, _| all.wrapping_mul(of));
        let (first_down, first_right) = (power(DOWN, h), power(RIGHT, w));
        // Two parts of ink may give one color.
        let mut numbers: HashMap<Rgb, u64> = HashMap::new();
        for t in 0..=255u8 {
            numbers.entry(blend(on, ink, t)).or_insert(u64::from(t) + 1);
        }
        let number = |c: &Rgb| numbers.get(c).copied().unwrap_or(1 << 20);
        let add = |all: u64, by: u64, n: u64| all.wrapping_mul(by).wrapping_add(n);
        let mut sums: HashMap<u64, char> = HashMap::new();
        for (c, cover) in &self.glyphs {
            // Lines and fields are frames, or the desktop, and no text.
            if ('\u{2500}'..='\u{259f}').contains(c) {
                continue;
            }
            let pixel = |x: usize, y: usize| number(&blend(on, ink, cover[y * w + x]));
            let column = |x| (0..h).fold(0, |all, y| add(all, DOWN, pixel(x, y)));
            let sum = (0..w).fold(0, |all, x| add(all, RIGHT, column(x)));
            sums.entry(sum).or_insert(*c);
        }
        let rows: Vec<Vec<u64>> = (0..p.height)
            .map(|y| p.row(y).iter().map(&number).collect())
            .collect();
        let mut columns = vec![0u64; p.width];
        let mut found = Vec::new();
        for (y, row) in rows.iter().enumerate() {
            for (x, all) in columns.iter_mut().enumerate() {
                *all = add(*all, DOWN, row[x]);
                if let Some(over) = y.checked_sub(h) {
                    *all = all.wrapping_sub(rows[over][x].wrapping_mul(first_down));
                }
            }
            let Some(top) = (y + 1).checked_sub(h) else {
                continue;
            };
            let mut sum = 0u64;
            let mut cells: Vec<Option<char>> = Vec::with_capacity(p.width);
            for (x, column) in columns.iter().enumerate() {
                sum = add(sum, RIGHT, *column);
                if let Some(over) = x.checked_sub(w) {
                    sum = sum.wrapping_sub(columns[over].wrapping_mul(first_right));
                }
                if x + 1 >= w {
                    cells.push(sums.get(&sum).copied());
                }
            }
            if cells.iter().all(|c| c.is_none_or(|c| c == ' ')) {
                continue;
            }
            for from in 0..w {
                let these: Vec<_> = cells.iter().skip(from).step_by(w).copied().collect();
                let mut nth = 0;
                for run in these.split(Option::is_none) {
                    let is_ink = |c: &Option<char>| *c != Some(' ');
                    if let (Some(a), Some(b)) =
                        (run.iter().position(is_ink), run.iter().rposition(is_ink))
                    {
                        let at = (from + (nth + a) * w, top);
                        let text = self.row(p, (on, ink), at, b - a + 1);
                        found.push(Line { at, on, text });
                    }
                    nth += run.len() + 1;
                }
            }
        }
        found
    }

    /// What each letter looks like. Two may look the same, as a space and a
    /// no-break space do: the one with the lower number counts.
    fn looks(&self, on: [u8; 3], inks: &[[u8; 3]]) -> Looks {
        let mut looks = HashMap::new();
        for (c, ink) in &self.glyphs {
            for color in inks {
                let cell: Vec<_> = ink.iter().map(|&t| blend(on, *color, t)).collect();
                looks.entry(cell).or_insert(*c);
            }
        }
        looks
    }

    fn read(&self, p: &Ppm, looks: &Looks, (x, y): (usize, usize), letters: usize) -> String {
        let (w, h) = self.cell;
        let letter = |n: usize| {
            let x = x + n * w;
            let pixels = (y..y + h).flat_map(|y| &p.row(y)[x..x + w]);
            let cell: Vec<_> = pixels.copied().collect();
            looks.get(&cell).copied().unwrap_or(UNREADABLE)
        };
        let text: String = (0..letters).map(letter).collect();
        text.trim_end().to_string()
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

    /// The first of the inks.
    pub const INK: [u8; 3] = INKS[0];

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
            self.write_in(r, (x, y), text, (on, INKS[ink]));
        }

        /// The same in any two colors.
        pub fn write_in(
            &mut self,
            r: &Reader,
            (x, y): (usize, usize),
            text: &str,
            (on, ink): (Rgb, Rgb),
        ) {
            let (w, h) = r.cell;
            for (i, c) in text.chars().enumerate() {
                let (_, glyph) = r.glyphs.iter().find(|(of, _)| *of == c).unwrap();
                for (at, t) in glyph.iter().enumerate() {
                    let (px, py) = (x + i * w + at % w, y + at / w);
                    assert!(px < self.width && at / w < h);
                    self.pixels[py * self.width + px] = blend(on, ink, *t);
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

    /// Its ground is the window's, and its place any pixel. A line that nothing
    /// ends goes on over a gap.
    #[test]
    fn a_line_is_found_wherever_it_is() {
        let r = letters();
        let (pale, dark) = ([0xf0, 0xf0, 0xaa], [0x96, 0x5a, 0x00]);
        let mut c = Canvas::new(120, 40, DARK);
        c.fill(3..29, pale);
        c.write_in(&r, (13, 5), "$ ld  names", (pale, BLACK));
        c.write_in(&r, (6, 12), "b", (pale, BLACK));
        c.fill(30..38, dark);
        c.write_in(&r, (9, 31), "pad0000", (dark, WHITE));
        let line = |at, on, text: &str| Line {
            at,
            on,
            text: text.into(),
        };
        let all = [
            line((13, 5), pale, "$ ld  names"),
            line((6, 12), pale, "b"),
            line((9, 31), dark, "pad0000"),
        ];
        assert_eq!(r.find(&c.picture(), &OF_DM), all);
        assert_eq!(r.find(&c.picture(), &OF_DM[4..5]), all[2..]);
        // One pixel of the `n` is somebody else's.
        c.pixels[8 * 120 + 13 + 6 * 4] = [1, 2, 3];
        let read = r.find(&c.picture(), &OF_DM);
        let read: Vec<_> = read.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(read, ["$ ld", "ames", "b", "pad0000"]);
        // A picture that is smaller than a letter.
        assert_eq!(r.find(&Canvas::new(3, 40, pale).picture(), &OF_DM), []);
    }

    #[test]
    fn dms_colors_are_dms() {
        use aspis_dm::look::{INK, PAIRS, RELIEF, TITLE_INK};
        let rgb = |c: aspis_raster::Color| [c.r, c.g, c.b];
        let pale = PAIRS.map(|p| (rgb(p.pale), rgb(INK)));
        let dark = PAIRS.map(|p| (rgb(p.dark), rgb(TITLE_INK)));
        let own = [RELIEF.ground, RELIEF.well].map(|on| (rgb(on), rgb(INK)));
        assert_eq!([&pale[..], &dark, &own].concat(), OF_DM);
    }

    #[test]
    fn a_file_that_is_no_atlas_is_refused() {
        assert!(Reader::new(b"").is_err());
        assert!(Reader::new(b"ASPISGLA").is_err());
    }
}
