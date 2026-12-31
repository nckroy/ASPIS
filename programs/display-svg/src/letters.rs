// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The console's letters in their three sizes, which are in the program
//! (ADR 0034), since the console must be there without a font service. The thread
//! that takes keys has them to know how large a cell of the console is. The one that
//! draws has them for the console, and for all other text until the first font is
//! there ([`Fonts`]).

use aspis_svg::Console;
use aspis_text::Text;
use glyph_atlas::Atlas;

/// The letters that windows are drawn with. No font is in the program: they come
/// from the font service while the system runs.
pub type Fonts = Text<'static>;

/// `cargo xtask` makes the atlases from the fonts, and says where they are.
macro_rules! atlas {
    ($height:literal) => {
        include_bytes!(concat!(env!("ASPIS_ATLAS_DIR"), "/atlas-", $height, ".bin"))
    };
}

static ATLASES: [&[u8]; 3] = [atlas!("16"), atlas!("24"), atlas!("32")];

pub fn letters() -> Console<'static> {
    let atlases = ATLASES.map(|octets| match Atlas::parse(octets) {
        Ok(a) => a,
        Err(e) => panic!("an atlas: {e:?}"),
    });
    match Console::new(atlases) {
        Some(c) => c,
        None => panic!("the console's cells are too large"),
    }
}
