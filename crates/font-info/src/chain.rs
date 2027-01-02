// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which fonts a text gets.

use alloc::vec::Vec;

use crate::{
    About, Name,
    limits::{CHAIN, FONTS},
};

/// CSS's generic families, as far as documents have them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Generic {
    /// `monospace`: all letters have one width.
    #[default]
    Mono,
    /// `sans-serif`.
    Sans,
}

/// A font that is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Font {
    /// Its number. No two fonts ever have the same one while the program that
    /// gave it runs.
    pub serial: u32,
    pub about: About,
}

/// What a text asks for.
#[derive(Clone, Copy, Debug)]
pub struct Want<I> {
    /// The names of families, the first of which is there counts most.
    pub names: I,
    /// What comes after all of them.
    pub generic: Generic,
    /// 1 to 1,000.
    pub weight: u16,
}

/// The fonts that there are, and what stands for the generic names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fonts {
    /// At most [`limits::FONTS`](crate::limits::FONTS).
    pub list: Vec<Font>,
    /// The families of `monospace` and of `sans-serif`.
    pub mono: Name,
    pub sans: Name,
    /// The families that a letter comes from which no other font has, in this
    /// order (ADR 0034, rule 1).
    pub fallbacks: Vec<Name>,
}

/// The fonts that a text is drawn from, by their places in [`Fonts::list`]: a
/// letter comes from the first that has it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    fonts: [u8; CHAIN],
    len: u8,
}

impl Chain {
    pub fn fonts(&self) -> impl Iterator<Item = usize> {
        let fonts = self.fonts.into_iter().map(usize::from);
        fonts.take(self.len.into())
    }

    fn add(&mut self, font: usize) {
        if self.fonts().any(|other| other == font) {
            return;
        }
        let Ok(font) = u8::try_from(font) else {
            return;
        };
        if let Some(place) = self.fonts.get_mut(usize::from(self.len)) {
            *place = font;
            self.len += 1;
        }
    }
}

impl Fonts {
    /// Whether its numbers and lists are within the limits.
    pub fn is_sound(&self) -> bool {
        self.list.len() <= FONTS
            && self.fallbacks.len() <= CHAIN
            && self.list.iter().all(|font| font.about.is_sound())
            && self.list.iter().enumerate().all(|(i, font)| {
                let others = self.list.get(i + 1..).unwrap_or(&[]);
                others.iter().all(|other| other.serial != font.serial)
            })
    }

    /// The fonts for a text, as CSS Fonts Module Level 4 matches them (section
    /// 5.2): for each family named the face with the nearest weight, upright
    /// before italic. After those come the family of the generic name, the one
    /// of `monospace`, and the fallbacks.
    pub fn chain<'a>(&self, want: Want<impl Iterator<Item = &'a str>>) -> Chain {
        let mut chain = Chain::default();
        let generic = match want.generic {
            Generic::Mono => &self.mono,
            Generic::Sans => &self.sans,
        };
        let mut add = |family: &str| {
            if let Some(font) = self.nearest(family, want.weight) {
                chain.add(font);
            }
        };
        want.names.for_each(&mut add);
        let after = [generic, &self.mono].into_iter().chain(&self.fallbacks);
        after.for_each(|family| add(family.as_str()));
        chain
    }

    /// The face of a family whose weight is nearest to `weight`. Of two that
    /// are alike it is the one that came later.
    pub fn nearest(&self, family: &str, weight: u16) -> Option<usize> {
        let faces = self.list.iter().map(|font| &font.about);
        nearest(faces, family, weight).map(|(place, _)| place)
    }
}

/// See [`Fonts::nearest`].
fn nearest<'a>(
    faces: impl Iterator<Item = &'a About>,
    family: &str,
    weight: u16,
) -> Option<(usize, &'a About)> {
    let faces = faces.enumerate();
    let faces = faces.filter(|(_, about)| about.family.is(family));
    faces.min_by_key(|(place, about)| {
        let far = far(weight, about.weight);
        (about.italic, far, core::cmp::Reverse(*place))
    })
}

/// The weights that windows have: what is strong, a heading among it, is bold.
pub const OF_WINDOWS: [u16; 2] = [400, 700];

/// Whether windows, which count in letters, can have this family, of which these
/// faces are there: **those that they would use, regular and bold, are
/// monospaced, and as wide as each other.** What other faces are like doesn't
/// matter.
pub fn is_for_windows<'a>(faces: impl Iterator<Item = &'a About> + Clone, family: &str) -> bool {
    let [regular, bold] = OF_WINDOWS.map(|weight| nearest(faces.clone(), family, weight));
    let (Some((_, regular)), Some((_, bold))) = (regular, bold) else {
        return false;
    };
    let wide = |a: &About, of: &About| u32::from(a.advance) * u32::from(of.units);
    regular.monospaced && bold.monospaced && wide(regular, bold) == wide(bold, regular)
}

/// How well a face's weight fits the one asked for: the least fits best.
///
/// - From 400 to 500: those from there up to 500, the lightest first. Then the
///   lighter ones, the heaviest first. Then those over 500.
/// - Under 400: the lighter ones, the heaviest first, and then the others.
/// - Over 500: the heavier ones, the lightest first, and then the others.
fn far(want: u16, has: u16) -> (u8, u16) {
    let off = has.abs_diff(want);
    if has == want {
        return (0, 0);
    }
    match want {
        400..=500 if has > want && has <= 500 => (1, off),
        400..=500 if has < want => (2, off),
        400..=500 => (3, off),
        ..400 => (if has < want { 1 } else { 2 }, off),
        _ => (if has > want { 1 } else { 2 }, off),
    }
}
