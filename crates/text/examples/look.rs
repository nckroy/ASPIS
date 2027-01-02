// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How smooth letters look: pages of a pad as PNG files, two ways beside each
//! other, black on a pale ground above and white on a dark one below.
//!
//! ```text
//! ASPIS_ATLAS_DIR=$PWD/build/atlas cargo run -p aspis-text --example look -- DIRECTORY
//! ```
//!
//! Each is written twice, the second time with every pixel as 2 by 2, as a screen
//! of twice the density shows it.

use std::{fs, path::Path as Place};

use aspis_fonts::{Catalog, Checked, info::Name};
use aspis_raster::{Path, Raster};
use aspis_svg::{Ask, Console, Face, Generic, Glyphs, Letters, Pen};
use aspis_text::Text;
use glyph_atlas::Atlas;

/// A page, in cells.
const COLUMNS: i32 = 50;
const PAGE: [&str; 13] = [
    " notes.txt                      9 lines  read-only",
    "",
    " The quick brown fox jumps over the lazy dog, and",
    " 0123456789 of them (all) did: {x} = [y] + a*b/c;",
    " Größe, naïve café, Ångström, jalapeño, œuvre, ß",
    " illicit fillings: Il1| O0Q 8B S5 rn m w vv W @#%&",
    "",
    " ┌────────────┬────────┐  ∀x ∈ ℝ: x² ≥ 0",
    " │ ls -l      │ 42 KiB │  → ⇒ ± ≈ ∑ √2 ½",
    " ├────────────┼────────┤  ▁▂▃▄▅▆▇█ ░▒▓",
    " │ readme.md  │  7 KiB │  привет, κόσμε",
    " └────────────┴────────┘",
    " $ sh% ps | grep idle > /tmp/x; echo \"done\" ~`^_",
];

type Rgb = [f64; 3];
const PALE: Rgb = [255.0, 255.0, 230.0];
const DARK: Rgb = [60.0, 60.0, 200.0];
const BLACK: Rgb = [0.0; 3];
const WHITE: Rgb = [255.0; 3];

/// What is done with a pixel's cover.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    /// It is what the letter covers, and colors are mixed by their numbers.
    Plain,
    /// So much of the bold letter in it, which makes the stems heavier.
    Heavier(f64),
    /// The curve of `aspis_text::limits::HEAVIER`.
    Curve(f64),
    /// Colors are mixed as light is, with this exponent.
    Light(f64),
}

struct Look<'a> {
    name: &'static str,
    ask: Ask<'a>,
    way: Way,
}

struct Sheet {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
}

struct Shop {
    text: Text<'static>,
    files: Catalog<Vec<u8>>,
    raster: Raster,
    path: Path,
}

impl Shop {
    /// A letter's cover: where it begins from its place, its width, and its rows.
    fn letter(&mut self, face: Face, letter: char) -> Option<(i32, i32, usize, Vec<u8>)> {
        while self.text.letter(face, letter).waits {
            while let Some(wish) = self.text.wish() {
                let is = self.files.block(wish.font, wish.block);
                self.text.answer(wish, is);
            }
        }
        let mut pen = Pen::new(&mut self.raster, &mut self.path);
        let glyph = self.text.glyph(face, letter, &mut pen)?;
        let rows = (0..glyph.mask.height()).flat_map(|y| glyph.mask.row(y).to_vec());
        let width = glyph.mask.width() as usize;
        Some((-glyph.left, -glyph.above, width, rows.collect()))
    }

    fn page(&mut self, sheet: &mut Sheet, look: &Look<'_>, at: (i32, i32), ink: Rgb, ground: Rgb) {
        let face = self.text.face(&look.ask);
        let line = self.text.line(face);
        let whole = |n: aspis_raster::Num| n.raw() >> 12;
        let (above, high) = (whole(line.ascent), whole(line.ascent) + whole(line.descent));
        let wide = whole(self.text.letter(face, 'x').advance);
        let bold = self.text.face(&Ask {
            weight: 700,
            ..look.ask
        });
        for (row, text) in PAGE.iter().enumerate() {
            // The title is the other way around.
            let (ink, ground) = if row == 0 {
                (ground, ink)
            } else {
                (ink, ground)
            };
            let top = at.1 + row as i32 * high;
            for y in top..top + high {
                for x in at.0..at.0 + COLUMNS * wide {
                    sheet.set(x, y, ground);
                }
            }
            for (column, letter) in text.chars().enumerate() {
                let place = (at.0 + column as i32 * wide, top + above);
                let mut covers = vec![(1.0, self.letter(face, letter))];
                if let Way::Heavier(part) = look.way {
                    covers = vec![
                        (1.0 - part, self.letter(face, letter)),
                        (part, self.letter(bold, letter)),
                    ];
                }
                let mut sum = std::collections::BTreeMap::new();
                for (part, cover) in covers {
                    let Some((left, above, width, cover)) = cover else {
                        continue;
                    };
                    for (i, c) in cover.iter().enumerate() {
                        let x = place.0 + left + (i % width) as i32;
                        let y = place.1 + above + (i / width) as i32;
                        *sum.entry((x, y)).or_insert(0.0) += part * f64::from(*c) / 255.0;
                    }
                }
                for ((x, y), cover) in sum {
                    let mixed = |i: usize| mix(look.way, ground[i], ink[i], cover);
                    sheet.set(x, y, [mixed(0), mixed(1), mixed(2)]);
                }
            }
        }
    }

    fn size(&self, look: &Look<'_>) -> (i32, i32) {
        let face = self.text.face(&look.ask);
        let line = self.text.line(face);
        let wide = self.text.letter(face, 'x').advance.raw() >> 12;
        let high = (line.ascent.raw() + line.descent.raw()) >> 12;
        (COLUMNS * wide, PAGE.len() as i32 * high)
    }
}

fn mix(way: Way, ground: f64, ink: f64, cover: f64) -> f64 {
    let cover = match way {
        Way::Curve(k) => cover + cover * (1.0 - cover) * k,
        _ => cover,
    };
    match way {
        Way::Light(g) => {
            let light = |v: f64| (v / 255.0).powf(g);
            let sum = light(ground) * (1.0 - cover) + light(ink) * cover;
            sum.powf(1.0 / g) * 255.0
        }
        _ => ground * (1.0 - cover) + ink * cover,
    }
}

impl Sheet {
    fn new(width: usize, height: usize) -> Self {
        Self {
            width,
            height,
            pixels: vec![128; width * height * 3],
        }
    }

    fn set(&mut self, x: i32, y: i32, color: Rgb) {
        if x < 0 || y < 0 || x as usize >= self.width || y as usize >= self.height {
            return;
        }
        let at = (y as usize * self.width + x as usize) * 3;
        for (to, v) in self.pixels[at..at + 3].iter_mut().zip(color) {
            *to = v.round().clamp(0.0, 255.0) as u8;
        }
    }

    /// Without compression, so that no other crate is needed.
    fn write(&self, file: &Place, times: usize) {
        let (width, height) = (self.width * times, self.height * times);
        let mut raw = Vec::with_capacity((width * 3 + 1) * height);
        for y in 0..height {
            raw.push(0);
            for x in 0..width {
                let at = (y / times * self.width + x / times) * 3;
                raw.extend(&self.pixels[at..at + 3]);
            }
        }
        let mut packed = vec![0x78, 0x01];
        let count = raw.chunks(65_535).count();
        for (i, part) in raw.chunks(65_535).enumerate() {
            packed.push(u8::from(i + 1 == count));
            packed.extend((part.len() as u16).to_le_bytes());
            packed.extend((!(part.len() as u16)).to_le_bytes());
            packed.extend(part);
        }
        let sums = raw.iter().fold((1u32, 0u32), |(a, b), v| {
            let a = (a + u32::from(*v)) % 65_521;
            (a, (b + a) % 65_521)
        });
        packed.extend((sums.1 << 16 | sums.0).to_be_bytes());
        let mut octets = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut chunk = |name: &[u8], data: &[u8]| {
            octets.extend((data.len() as u32).to_be_bytes());
            let start = octets.len();
            octets.extend(name);
            octets.extend(data);
            let sum = octets[start..].iter().fold(u32::MAX, |sum, v| {
                (0..8).fold(sum ^ u32::from(*v), |s, _| s >> 1 ^ (0xedb8_8320 * (s & 1)))
            });
            octets.extend((!sum).to_be_bytes());
        };
        let mut head = (width as u32).to_be_bytes().to_vec();
        head.extend((height as u32).to_be_bytes());
        head.extend([8, 2, 0, 0, 0]);
        chunk(b"IHDR", &head);
        chunk(b"IDAT", &packed);
        chunk(b"IEND", &[]);
        fs::write(file, octets).unwrap();
    }
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .expect("a directory for the pictures");
    let atlases = std::env::var("ASPIS_ATLAS_DIR").expect("ASPIS_ATLAS_DIR");
    let atlas = |height: u32| {
        let octets = fs::read(format!("{atlases}/atlas-{height}.bin")).unwrap();
        Atlas::parse(octets.leak()).unwrap()
    };
    let name = |text| Name::new(text).unwrap();
    let mono = name("Noto Sans Mono");
    let fallbacks = vec![name("Noto Sans Math"), name("Noto Sans Symbols")];
    let mut files = Catalog::new(mono, mono, fallbacks);
    for file in [
        "Mono-Regular",
        "Mono-Bold",
        "Math-Regular",
        "Symbols-Regular",
    ] {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/fonts");
        let octets = fs::read(format!("{dir}/NotoSans{file}.ttf")).unwrap();
        let checked = Checked::new(&octets).unwrap();
        files.add(octets, checked, true).unwrap();
    }
    let console = Console::new([atlas(16), atlas(24), atlas(32)]).unwrap();
    let mut text = Text::new(console);
    assert!(text.set_fonts(files.fonts()));
    let mut shop = Shop {
        text,
        files,
        raster: Raster::new().unwrap(),
        path: Path::new(),
    };
    let look = |name, size: i32, weight, way| Look {
        name,
        ask: Ask::generic(
            Generic::Mono,
            aspis_raster::Num::from_raw(size * 4096),
            weight,
        ),
        way,
    };
    let today = Look {
        ask: Ask::generic(
            Generic::Console,
            aspis_raster::Num::from_raw(16 * 4096),
            400,
        ),
        ..look("today", 16, 400, Way::Plain)
    };
    let plain = || look("plain", 15, 400, Way::Plain);
    let pairs = [
        ("1-today-and-new", [today, plain()]),
        (
            "2-new-and-heavier",
            [plain(), look("", 15, 400, Way::Heavier(0.2))],
        ),
        (
            "3-new-and-curve",
            [plain(), look("", 15, 400, Way::Curve(0.4))],
        ),
        (
            "4-new-and-light",
            [plain(), look("", 15, 400, Way::Light(2.2))],
        ),
        (
            "5-new-and-half-way-to-light",
            [plain(), look("", 15, 400, Way::Light(1.45))],
        ),
        ("6-new-and-bold", [plain(), look("", 15, 700, Way::Plain)]),
        ("7-new-and-20", [plain(), look("", 20, 400, Way::Plain)]),
    ];
    for (file, looks) in pairs {
        let sizes = looks.each_ref().map(|look| shop.size(look));
        let high = sizes[0].1.max(sizes[1].1);
        let width = sizes[0].0 + sizes[1].0 + 36;
        let mut sheet = Sheet::new(width as usize, (2 * high + 36) as usize);
        let mut x = 12;
        for (look, (wide, _)) in looks.iter().zip(sizes) {
            shop.page(&mut sheet, look, (x, 12), BLACK, PALE);
            shop.page(&mut sheet, look, (x, 24 + high), WHITE, DARK);
            x += wide + 12;
            print!("{} ", look.name);
        }
        sheet.write(&Place::new(&out).join(format!("{file}.png")), 1);
        sheet.write(&Place::new(&out).join(format!("{file}-2x.png")), 2);
        println!("{file}");
    }
}
