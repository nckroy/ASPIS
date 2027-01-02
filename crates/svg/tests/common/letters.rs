// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Letters for tests, of no font.

use aspis_raster::{Num, PixelRect};
use aspis_svg::{Ask, Console, Face, Letter, Letters, Line, Looks};
use glyph_atlas::{Atlas, Header, REPLACEMENT};

/// Letters that are all of other widths, with parts of a pixel, and that
/// reach out on all sides. A face is as large as its style says, wherever it
/// is, and its letters cost nothing to make.
pub struct Uneven;

impl Uneven {
    /// Pixels to the left, above, to the right and below of a letter's place.
    pub fn reach(face: Face) -> [i32; 4] {
        let size = i32::from(face.number[0]);
        [2, size, 2 * size, size / 4]
    }
}

impl Letters for Uneven {
    fn face(&self, ask: &Ask<'_>) -> Face {
        let size = (ask.size.raw() / 4096).clamp(0, 400);
        Face {
            number: [size as u16, 0, 0, 0, 0, 0, 0, 0],
            size: Num::from_raw(size * 4096),
            pixels: Num::from_raw(size.max(1) * 4096),
        }
    }

    fn line(&self, face: Face) -> Line {
        Line {
            monospaced: false,
            ascent: face.size,
            descent: Num::from_raw(face.size.raw() / 4),
        }
    }

    fn letter(&self, face: Face, letter: char) -> Letter {
        let part = 1024 + (letter as u32 % 7) as i32 * 500;
        let [left, above, right, below] = Self::reach(face);
        Letter {
            advance: Num::from_raw(i32::from(face.number[0]) * part),
            looks: Looks::Mask {
                reach: PixelRect::new(-left, -above, right, below),
                making: 0,
            },
            waits: false,
        }
    }
}

/// An atlas as the kernel's console has them, with the letters of ASCII. Each
/// has a picture in which no two pixels beside each other are the same.
pub fn atlas(cell_width: u16, cell_height: u16, baseline: u16) -> &'static [u8] {
    let letters: Vec<char> = (' '..='~').chain([REPLACEMENT]).collect();
    let header = Header {
        cell_width,
        cell_height,
        baseline,
        glyph_count: letters.len() as u32,
    };
    let mut octets = header.to_bytes().to_vec();
    for letter in &letters {
        octets.extend(u32::from(*letter).to_le_bytes());
    }
    for (i, _) in letters.iter().enumerate() {
        let pixels = usize::from(cell_width) * usize::from(cell_height);
        octets.extend((0..pixels).map(|k| (i * 31 + k * 67) as u8));
    }
    octets.leak()
}

/// The atlases of the console's real letters, by their height.
///
/// They are made from the fonts when ASPIS is built, and aren't in the
/// repository. **Without them a test fails:** one that is left out would look
/// like one that passed.
pub fn atlases() -> [(u32, Atlas<'static>); 3] {
    [16, 24, 32].map(|height| {
        let Some(place) = std::env::var_os("ASPIS_ATLAS_DIR") else {
            panic!(
                "ASPIS_ATLAS_DIR isn't set, so the console's letters aren't here. `cargo xtask \
                 test --host` sets it. By hand: `cargo xtask build`, and then \
                 `ASPIS_ATLAS_DIR=$PWD/build/atlas cargo test -p aspis-svg`"
            );
        };
        let file = std::path::Path::new(&place).join(format!("atlas-{height}.bin"));
        let octets = std::fs::read(&file)
            .unwrap_or_else(|e| panic!("{}: {e} (`cargo xtask build` makes it)", file.display()));
        (height, Atlas::parse(octets.leak()).unwrap())
    })
}

/// The console's real letters, which are read once.
pub fn real() -> Console<'static> {
    static REAL: std::sync::OnceLock<Console<'static>> = std::sync::OnceLock::new();
    *REAL.get_or_init(|| Console::new(atlases().map(|(_, atlas)| atlas)).unwrap())
}

/// The console's three sizes, made by hand.
pub fn console() -> Console<'static> {
    static MADE: std::sync::OnceLock<Console<'static>> = std::sync::OnceLock::new();
    *MADE.get_or_init(|| {
        let sizes = [(7, 16, 12), (11, 24, 18), (14, 32, 24)];
        Console::new(sizes.map(|(w, h, base)| Atlas::parse(atlas(w, h, base)).unwrap())).unwrap()
    })
}
