// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fonts that are there.

use alloc::{boxed::Box, vec::Vec};

use aspis_font_info::{BLOCK, Fonts, Name, Writer, is_for_windows, limits::FONTS};

use crate::{
    Checked, Font,
    limits::{LOADED, LOADED_OCTETS},
};

/// Fonts that passed their check, with their files. `F` is whatever keeps a
/// file's octets: those of a shipped font stay in the initial image, and those
/// of a loaded one are on the heap.
///
/// **Each change has a number** ([`Catalog::generation`]), so whoever keeps
/// something about fonts sees at once that it may no longer hold.
#[derive(Debug)]
pub struct Catalog<F> {
    entries: Vec<Entry<F>>,
    /// What stands for `monospace`: the chosen one if it is there, or else the
    /// system's.
    mono: Name,
    shipped_mono: Name,
    chosen: Option<Name>,
    sans: Name,
    fallbacks: Vec<Name>,
    generation: u64,
    /// The last number that a font was given.
    serial: u32,
}

#[derive(Debug)]
struct Entry<F> {
    file: F,
    font: Checked,
    serial: u32,
    shipped: bool,
}

/// Why a font that passed its check isn't added all the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Full {
    /// The same file is there already, with this number.
    Twice(u32),
    /// There are as many as there may be.
    Fonts,
    /// Together they would have too many octets.
    Octets,
    /// It wasn't checked with this file.
    Other,
}

impl<F: AsRef<[u8]>> Catalog<F> {
    /// Without a font. The names are the families that stand for `monospace`
    /// and `sans-serif`, and those that a letter comes from that no other has.
    pub fn new(mono: Name, sans: Name, fallbacks: Vec<Name>) -> Self {
        Self {
            entries: Vec::new(),
            mono,
            shipped_mono: mono,
            chosen: None,
            sans,
            fallbacks,
            generation: 1,
            serial: 0,
        }
    }

    /// Counts the changes, from 1 on.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Adds a font, and answers its number, which no other font gets. If
    /// another one of its family has the same weight, this one is taken from
    /// now on.
    pub fn add(&mut self, file: F, font: Checked, shipped: bool) -> Result<u32, Full> {
        let octets = file.as_ref();
        if font.font(octets).is_none() {
            return Err(Full::Other);
        }
        if let Some(same) = self.entries.iter().find(|e| e.file.as_ref() == octets) {
            return Err(Full::Twice(same.serial));
        }
        let loaded = || self.entries.iter().filter(|entry| !entry.shipped);
        if self.entries.len() >= FONTS || !shipped && loaded().count() >= LOADED {
            return Err(Full::Fonts);
        }
        let sum: usize = loaded().map(|entry| entry.file.as_ref().len()).sum();
        if !shipped && sum + octets.len() > LOADED_OCTETS {
            return Err(Full::Octets);
        }
        self.serial = self.serial.checked_add(1).ok_or(Full::Fonts)?;
        self.entries.push(Entry {
            file,
            font,
            serial: self.serial,
            shipped,
        });
        self.settle();
        self.generation += 1;
        Ok(self.serial)
    }

    /// Takes a loaded font away, and answers its file. None for a shipped one,
    /// which stays, and for a number that is none's.
    pub fn remove(&mut self, serial: u32) -> Option<F> {
        let mut entries = self.entries.iter();
        let at = entries.position(|entry| entry.serial == serial && !entry.shipped)?;
        let file = self.entries.remove(at).file;
        self.settle();
        self.generation += 1;
        Some(file)
    }

    /// Has another family stand for `monospace`, or the system's own. **It counts
    /// while it has the faces that windows need** ([`is_for_windows`]), also if
    /// those come later. Until then, and once it hasn't any more, it is the
    /// system's own.
    pub fn choose(&mut self, family: Option<Name>) {
        if self.chosen != family {
            self.chosen = family;
            self.settle();
            self.generation += 1;
        }
    }

    pub const fn chosen(&self) -> Option<Name> {
        self.chosen
    }

    fn settle(&mut self) {
        let there = self.chosen.filter(|family| {
            let faces = self.entries.iter().map(|entry| &entry.font.about);
            is_for_windows(faces, family.as_str())
        });
        self.mono = there.unwrap_or(self.shipped_mono);
    }

    /// What whoever draws has to know of all of them.
    pub fn fonts(&self) -> Fonts {
        let entries = self.entries.iter();
        Fonts {
            list: entries
                .map(|entry| aspis_font_info::Font {
                    serial: entry.serial,
                    about: entry.font.about,
                })
                .collect(),
            mono: self.mono,
            sans: self.sans,
            fallbacks: self.fallbacks.clone(),
        }
    }

    /// A font by its number.
    pub fn font(&self, serial: u32) -> Option<Font<'_>> {
        let entry = self.entries.iter().find(|entry| entry.serial == serial)?;
        entry.font.font(entry.file.as_ref())
    }

    /// Whether it came with the system. False if there is no such font.
    pub fn is_shipped(&self, serial: u32) -> bool {
        let mut entries = self.entries.iter();
        entries.any(|entry| entry.serial == serial && entry.shipped)
    }

    /// The outlines of 32 letters of a font, as
    /// [`Block::open`](aspis_font_info::Block::open) reads them. None if there
    /// is no such font.
    pub fn block(&self, serial: u32, block: u32) -> Option<Box<[u8]>> {
        let font = self.font(serial)?;
        let mut writer = Writer::default();
        let mut pieces = Vec::new();
        for i in 0..BLOCK {
            let character = block
                .checked_mul(BLOCK)
                .and_then(|first| first.checked_add(i));
            let character = character.and_then(char::from_u32);
            let glyph = character.and_then(|character| font.glyph(character));
            // Each letter was looked at in the check, so none is wrong.
            match glyph.map(|glyph| (glyph, font.outline(glyph, &mut pieces))) {
                Some((glyph, Ok(_))) => writer.letter(font.advance(glyph), &pieces),
                _ => writer.missing(),
            }
        }
        writer.done()
    }
}
