// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Looking at every letter of a font once, before it is used.

use alloc::{vec, vec::Vec};

use aspis_font_info::{About, Extent, Frame, Piece, limits::EMS};

use crate::{
    Flaw, Font, Glyph, Refused, Tables,
    limits::{STEPS, STEPS_OF_ALL},
};

/// The letters that text is made of, printable ASCII.
const ASCII: core::ops::RangeInclusive<char> = ' '..='~';
/// The full block.
const FULL: char = '\u{2588}';

/// A check in progress. It can stop after some steps and go on later, so that
/// whoever checks can also do other work, or give up.
///
/// **Only letters that a character has are looked at.** Fonts have others too,
/// which nothing here ever draws.
#[derive(Debug)]
pub struct Check {
    /// A bit for each letter that a character has.
    mapped: Vec<u64>,
    /// The span of characters that comes next, and then the letter.
    span: usize,
    glyph: u32,
    steps: u64,
    pieces: Vec<Piece>,
}

/// A font that passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub tables: Tables,
    pub about: About,
}

impl Checked {
    /// Opens a file and checks all of it in one go.
    pub fn new(file: &[u8]) -> Result<Self, Refused> {
        let tables = Tables::open(file)?;
        let mut check = Check::new(&tables);
        loop {
            if let Some(checked) = check.go(file, &tables, u32::MAX)? {
                return Ok(checked);
            }
        }
    }

    /// The font, of the file that it was checked with.
    pub fn font<'a>(&'a self, file: &'a [u8]) -> Option<Font<'a>> {
        Font::new(file, &self.tables)
    }
}

impl Check {
    pub fn new(tables: &Tables) -> Self {
        let words = Font { file: &[], tables }.glyphs().div_ceil(64);
        Self {
            mapped: vec![0; words.into()],
            span: 0,
            glyph: 0,
            steps: 0,
            pieces: Vec::new(),
        }
    }

    /// The steps that it took so far: a character or an octet of an outline
    /// that was looked at.
    pub const fn steps(&self) -> u64 {
        self.steps
    }

    /// Goes on for some `steps`, and a few more. Answers what the font is once
    /// all has been looked at, and None before that.
    pub fn go(
        &mut self,
        file: &[u8],
        tables: &Tables,
        steps: u32,
    ) -> Result<Option<Checked>, Refused> {
        let font = Font::new(file, tables).ok_or(Refused::NotAFont)?;
        let until = self.steps.saturating_add(steps.into());
        while self.span < font.map().spans() {
            if self.steps >= until {
                return Ok(None);
            }
            self.span(&font)?;
        }
        while self.glyph < u32::from(font.glyphs()) {
            if self.steps >= until {
                return Ok(None);
            }
            let (glyph, word) = (self.glyph, self.glyph / 64);
            self.glyph += 1;
            let mapped = self.mapped.get(word as usize).copied().unwrap_or(0);
            if mapped & 1 << (glyph % 64) != 0
                && let Some(glyph) = font.has(glyph)
            {
                self.letter(&font, glyph)?;
            }
        }
        let about = self.about(&font)?;
        Ok(Some(Checked {
            tables: tables.clone(),
            about,
        }))
    }

    fn took(&mut self, steps: u32) -> Result<(), Refused> {
        self.steps += u64::from(steps);
        if self.steps > STEPS_OF_ALL {
            return Err(Refused::TooDear);
        }
        Ok(())
    }

    fn span(&mut self, font: &Font<'_>) -> Result<(), Refused> {
        let glyphs = font.glyphs();
        let mapped = &mut self.mapped;
        let mut mark = |letter: u32| {
            if letter < u32::from(glyphs)
                && let Some(word) = mapped.get_mut(letter as usize / 64)
            {
                *word |= 1 << (letter % 64);
            }
        };
        let took = font
            .map()
            .letters_of(font.file, self.span, glyphs.into(), &mut mark);
        self.span += 1;
        self.took(took + 1)
    }

    fn letter(&mut self, font: &Font<'_>, glyph: Glyph) -> Result<Extent, Refused> {
        let (extent, took) = font.outline_in(glyph, &mut self.pieces);
        debug_assert!(took <= STEPS);
        self.took(took + 1)?;
        let extent = extent.map_err(|flaw| Refused::Letter(glyph.0, flaw))?;
        if i32::from(font.advance(glyph)) > EMS * i32::from(font.units()) {
            return Err(Refused::Letter(glyph.0, Flaw::TooFar));
        }
        Ok(extent)
    }

    fn about(&mut self, font: &Font<'_>) -> Result<About, Refused> {
        let width = |character| font.glyph(character).map(|glyph| font.advance(glyph));
        let zero = width('0');
        let monospaced =
            zero.is_some_and(|zero| zero > 0) && ASCII.into_iter().all(|c| width(c) == zero);
        let cell = font.glyph(FULL).filter(|_| monospaced);
        let cell = cell.map(|glyph| self.letter(font, glyph)).transpose()?;
        let tables = font.tables;
        let most = 4 * font.units();
        let mut about = About {
            family: tables.family,
            weight: tables.weight,
            italic: tables.italic,
            monospaced,
            units: font.units(),
            ascent: tables.ascent,
            descent: tables.descent,
            // Without a `0` half an em is a guess as good as others.
            advance: zero.unwrap_or(font.units() / 2).min(most),
            cell: cell.map(|full| Frame {
                left: full.left,
                bottom: full.bottom,
                right: full.right,
                top: full.top,
            }),
        };
        // A block that isn't as large as a cell can't stand for one.
        if !about.is_sound() {
            about.cell = None;
        }
        debug_assert!(about.is_sound(), "{about:?}");
        Ok(about)
    }
}
