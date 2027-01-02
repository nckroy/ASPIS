// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use core::fmt;

use crate::limits::NAME;

/// The name of a font family: 1 to 64 octets of text, without a control
/// character and without a space at either end.
///
/// **A font file says anything it likes here.** Whoever shows one puts it in
/// quotation marks.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Name {
    octets: [u8; NAME],
    len: u8,
}

impl Name {
    /// None for a text that is no such name.
    pub fn new(text: &str) -> Option<Self> {
        let fine = !text.is_empty()
            && text.trim() == text
            && !text.chars().any(|c| c.is_control() || hides(c));
        let mut octets = [0; NAME];
        octets
            .get_mut(..text.len())?
            .copy_from_slice(text.as_bytes());
        fine.then_some(Self {
            octets,
            len: text.len() as u8,
        })
    }

    pub fn as_str(&self) -> &str {
        let octets = self.octets.get(..usize::from(self.len)).unwrap_or(&[]);
        core::str::from_utf8(octets).unwrap_or("")
    }

    /// Whether it is that name. Capital letters make no difference, as CSS has
    /// it for the names of families.
    pub fn is(&self, name: &str) -> bool {
        let small = |text: &str| -> usize { text.chars().flat_map(char::to_lowercase).count() };
        let (a, b) = (self.as_str(), name);
        small(a) == small(b)
            && (a.chars().flat_map(char::to_lowercase)).eq(b.chars().flat_map(char::to_lowercase))
    }
}

/// Whether a character shows nothing, or switches the direction of what comes
/// after it. In a name either would only make it look like another one.
const fn hides(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{61c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}
