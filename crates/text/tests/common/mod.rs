// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shipped fonts, read as the font service reads them, and what stands
//! between them and [`Text`].

#![allow(dead_code)]

use aspis_fonts::{
    Catalog, Checked,
    info::{Name, block_of},
};
use aspis_raster::{Num, Path, Raster};
use aspis_svg::{Ask, Console, Face, Generic, Glyph, Glyphs, Letters, Looks, Pen};
use aspis_text::Text;
use glyph_atlas::{Atlas, Header, REPLACEMENT};

pub const SHIPPED: [&str; 4] = [
    "NotoSansMono-Regular",
    "NotoSansMono-Bold",
    "NotoSansMath-Regular",
    "NotoSansSymbols-Regular",
];

/// A shipped file. `cargo xtask` puts the same octets into the initial image.
pub fn file(name: &str) -> Vec<u8> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/fonts/");
    std::fs::read(format!("{dir}{name}.ttf")).unwrap()
}

pub type Files = Catalog<Vec<u8>>;

pub fn empty() -> Files {
    let name = |text| Name::new(text).unwrap();
    let mono = name("Noto Sans Mono");
    let fallbacks = vec![name("Noto Sans Math"), name("Noto Sans Symbols")];
    Files::new(mono, mono, fallbacks)
}

pub fn add(files: &mut Files, file: Vec<u8>) -> u32 {
    let checked = Checked::new(&file).unwrap();
    files.add(file, checked, false).unwrap()
}

pub fn shipped() -> Files {
    let mut files = empty();
    for name in SHIPPED {
        add(&mut files, file(name));
    }
    files
}

/// An atlas as the kernel's console has them. Each letter of ASCII has a picture
/// of its own.
fn atlas(cell_width: u16, cell_height: u16, baseline: u16) -> &'static [u8] {
    let letters: Vec<char> = (' '..='~').chain([REPLACEMENT]).collect();
    let header = Header {
        cell_width,
        cell_height,
        baseline,
        glyph_count: letters.len() as u32,
    };
    let area = usize::from(cell_width) * usize::from(cell_height);
    let mut octets = header.to_bytes().to_vec();
    for letter in &letters {
        octets.extend(u32::from(*letter).to_le_bytes());
    }
    for i in 0..letters.len() {
        octets.extend((0..area).map(|k| (i * 31 + k * 67) as u8));
    }
    octets.leak()
}

pub fn console() -> Console<'static> {
    let sizes = [(7, 16, 12), (11, 24, 18), (14, 32, 24)];
    Console::new(sizes.map(|(w, h, b)| Atlas::parse(atlas(w, h, b)).unwrap())).unwrap()
}

/// With all fonts of a catalog and none of their letters.
pub fn told(files: &Files) -> Text<'static> {
    let mut text = Text::new(console());
    assert!(text.set_fonts(files.fonts()));
    text
}

/// Answers all wishes, and says how many there were.
pub fn serve(text: &mut Text<'_>, files: &Files) -> usize {
    let mut count = 0;
    while let Some(wish) = text.wish() {
        assert!(text.answer(wish, files.block(wish.font, wish.block)));
        count += 1;
    }
    count
}

pub fn n(v: f64) -> Num {
    Num::from_raw((v * 4096.0).round() as i32)
}

pub fn mono(size: f64) -> Ask<'static> {
    Ask::generic(Generic::Mono, n(size), 400)
}

/// Asks for a letter until it is there.
pub fn bring(text: &mut Text<'_>, files: &Files, face: Face, letter: char) {
    for _ in 0..20 {
        if !text.letter(face, letter).waits {
            return;
        }
        serve(text, files);
    }
    panic!("U+{:04X} never comes", letter as u32);
}

/// What makes pictures, and holds each to what was said of it before.
pub struct Maker {
    raster: Raster,
    path: Path,
    /// The most that one took of what was said, in percent.
    pub most: u64,
}

impl Maker {
    pub fn new() -> Self {
        Self {
            raster: Raster::new().unwrap(),
            path: Path::new(),
            most: 0,
        }
    }

    pub fn picture<'a>(
        &mut self,
        text: &'a mut Text<'_>,
        face: Face,
        letter: char,
    ) -> Option<Glyph<'a>> {
        let said = text.letter(face, letter);
        let made = text.made();
        let mut pen = Pen::new(&mut self.raster, &mut self.path);
        let is = text.glyph(face, letter, &mut pen).is_some();
        let took = pen.took();
        let made = text.made() - made;
        let Looks::Mask { reach, making } = said.looks else {
            assert!(!is, "{letter:?}: {said:?}");
            return None;
        };
        assert!(took <= making, "{letter:?}: {took} of {making}");
        assert!(made <= 1 && (made == 1) == (took > 0), "{letter:?}: {made}");
        if took > 0 {
            self.most = self.most.max(took * 100 / making);
        }
        let mut pen = Pen::new(&mut self.raster, &mut self.path);
        let glyph = text.glyph(face, letter, &mut pen).unwrap();
        assert_eq!(pen.took(), 0, "{letter:?} is made again");
        let (w, h) = (glyph.mask.width() as i32, glyph.mask.height() as i32);
        let is = [-glyph.left, -glyph.above, w - glyph.left, h - glyph.above];
        assert_eq!(is, [reach.x0, reach.y0, reach.x1, reach.y1], "{letter:?}");
        Some(glyph)
    }
}

pub fn block(letter: char) -> u32 {
    block_of(letter).0
}
