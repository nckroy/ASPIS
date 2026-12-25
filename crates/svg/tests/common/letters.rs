// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Letters for tests, of no font.

use aspis_raster::Num;
use aspis_svg::{Console, Face, Letters, Style};
use glyph_atlas::{Atlas, Header, REPLACEMENT};

/// Letters that are all of other widths, with parts of a pixel, and that
/// reach out on all sides. A face is as large as its style says.
pub struct Uneven;

impl Letters for Uneven {
    fn face(&self, style: &Style) -> Face {
        let size = (style.font_size.raw() / 4096).clamp(0, 400) as u16;
        Face {
            number: size,
            above: size,
            below: size / 4,
            left: 2,
            right: 2 * size,
            narrowest: Num::from_raw(i32::from(size) * 1024),
        }
    }

    fn advance(&self, face: Face, letter: char) -> Num {
        let part = 1024 + (letter as u32 % 7) as i32 * 500;
        Num::from_raw(i32::from(face.number) * part)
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
