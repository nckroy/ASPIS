// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The passphrase as it is typed, and what a new one is refused for.
//!
//! A passphrase has 15 to 128 characters, each a printable ASCII character
//! or the space. Nothing is trimmed or changed.
//!
//! The check of a new one catches carelessness alone. This isn't what NIST
//! SP 800-63B-4 asks for: only the least length is that standard's, for a
//! password that stands alone. Whoever has the disk guesses without limit,
//! and no list that fits here would stop that.

use alloc::boxed::Box;
use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The least characters of a passphrase.
pub const LEAST: usize = 15;
/// The most characters of a passphrase.
pub const MOST: usize = 128;
/// The least different characters of a new passphrase.
pub const LEAST_DIFFERENT: usize = 5;

/// Phrases that anybody tries first, in lower case and without spaces:
/// the alphabet, rows of digits and of the keyboard, the prompt's own
/// sentences, and famous phrases. At most 64.
const LISTED: &[&str] = &[
    "abcdefghijklmno",
    "abcdefghijklmnop",
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",
    "abcdefghijklmnopqrstuvwxyz0123456789",
    "0123456789abcdef",
    "0123456789abcdefghijklmnopqrstuvwxyz",
    "012345678901234",
    "0123456789012345",
    "01234567890123456789",
    "123456789012345",
    "1234567890123456",
    "12345678901234567890",
    "123456789123456",
    "123456789123456789",
    "123456789101112",
    "12345678910111213",
    "098765432109876",
    "09876543210987654321",
    "987654321098765",
    "98765432109876543210",
    "1234567890qwertyuiop",
    "1234567890-=qwertyuiop[]",
    "qwertyuiopasdfg",
    "qwertyuiopasdfghjkl",
    "qwertyuiopasdfghjklzxcvbnm",
    "qwertyuiop[]asdfghjkl;'zxcvbnm,./",
    "asdfghjklzxcvbnm",
    "1qaz2wsx3edc4rfv",
    "1qaz2wsx3edc4rfv5tgb",
    "1q2w3e4r5t6y7u8i",
    "1q2w3e4r5t6y7u8i9o0p",
    "qazwsxedcrfvtgb",
    "qazwsxedcrfvtgbyhnujmikolp",
    "azertyuiopqsdfghjklmwxcvbn",
    "qwertzuiopasdfghjklyxcvbnm",
    "passwordpassword",
    "passphrasepassphrase",
    "newpassphrase:oncemore:",
    "newpassphraseoncemore",
    "fiveormorerandomwords",
    "fiveormorerandomwordsaregood",
    "fiveormorerandomwordsaregood.",
    "lettersandspacesaresafest",
    "nobodycanrecoverit",
    "nobodycanrecoverit.",
    "youneeditateverystart",
    "youneeditateverystart.",
    "typethisnode'spassphrase",
    "thisnode'spassphrase",
    "correcthorsebatterystaple",
    "thequickbrownfoxjumpsoverthelazydog",
    "thequickbrownfox",
    "tobeornottobethatisthequestion",
    "tobeornottobe,thatisthequestion",
    "maytheforcebewithyou",
    "iloveyouiloveyou",
    "opensesameopensesame",
    "loremipsumdolorsitamet",
    "itwasthebestoftimes,itwastheworstoftimes",
    "itwasthebestoftimesitwastheworstoftimes",
    "allworkandnoplaymakesjackadullboy",
    "onceuponatimeinalandfarfaraway",
    "letmeinletmeinletmein",
];

const _: () = assert!(LISTED.len() <= 64);

/// Why a new passphrase is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weak {
    /// Fewer than [`LEAST`] characters.
    TooShort,
    /// More than [`MOST`] characters.
    TooLong,
    /// Fewer than [`LEAST_DIFFERENT`] different characters.
    FewDifferent,
    /// It is on the built-in list, compared whole, in lower case and without
    /// spaces.
    Listed,
}

/// A typed passphrase. It clears itself on drop, compares in constant time
/// and prints `..`.
pub struct Phrase {
    octets: Box<[u8; MOST]>,
    /// How many characters were typed, which can be more than are kept: a
    /// phrase that is too long is refused, never cut.
    typed: usize,
}

impl Phrase {
    /// Nothing typed yet.
    #[expect(clippy::new_without_default, reason = "an empty one is no value")]
    pub fn new() -> Self {
        Self {
            octets: Box::new([0; MOST]),
            typed: 0,
        }
    }

    /// Adds a character. `false`, and nothing changes, for one that a
    /// passphrase can't have.
    pub fn push(&mut self, c: char) -> bool {
        let Some(octet) = u8::try_from(c).ok().filter(|o| (b' '..=b'~').contains(o)) else {
            return false;
        };
        if let Some(to) = self.octets.get_mut(self.typed) {
            *to = octet;
        }
        self.typed = self.typed.saturating_add(1);
        true
    }

    /// Takes back the last character. `false` if there is none.
    pub fn pop(&mut self) -> bool {
        let Some(typed) = self.typed.checked_sub(1) else {
            return false;
        };
        self.typed = typed;
        if let Some(last) = self.octets.get_mut(typed) {
            last.zeroize();
        }
        true
    }

    /// How many characters were typed.
    pub(crate) fn typed(&self) -> usize {
        self.typed
    }

    /// The octets. `None` if it is too short or too long to be a passphrase.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        (LEAST..=MOST)
            .contains(&self.typed)
            .then(|| &self.octets[..self.typed])
    }

    /// Whether exactly `word` was typed.
    pub(crate) fn is(&self, word: &str) -> bool {
        self.octets.get(..self.typed) == Some(word.as_bytes())
    }

    /// Whether it may become a node's passphrase.
    pub fn check_new(&self) -> Result<(), Weak> {
        let Some(octets) = self.as_bytes() else {
            return Err(if self.typed < LEAST {
                Weak::TooShort
            } else {
                Weak::TooLong
            });
        };
        let different = (b' '..=b'~').filter(|o| octets.contains(o)).count();
        if different < LEAST_DIFFERENT {
            return Err(Weak::FewDifferent);
        }
        let plain = || {
            octets
                .iter()
                .filter(|o| **o != b' ')
                .map(u8::to_ascii_lowercase)
        };
        if LISTED.iter().any(|entry| plain().eq(entry.bytes())) {
            return Err(Weak::Listed);
        }
        Ok(())
    }
}

impl Drop for Phrase {
    fn drop(&mut self) {
        self.octets[..].zeroize();
        self.typed.zeroize();
    }
}

impl ZeroizeOnDrop for Phrase {}

impl ConstantTimeEq for Phrase {
    fn ct_eq(&self, other: &Self) -> Choice {
        // Past its end each is zeros, which no character is.
        self.octets[..].ct_eq(&other.octets[..]) & self.typed.ct_eq(&other.typed)
    }
}

impl PartialEq for Phrase {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Phrase {}

impl fmt::Debug for Phrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Phrase(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each entry can be typed, with spaces if it is short, and is found.
    #[test]
    fn every_listed_phrase_is_refused() {
        for entry in LISTED {
            for upper in [false, true] {
                let mut phrase = Phrase::new();
                for c in entry.chars() {
                    assert!(phrase.push(if upper { c.to_ascii_uppercase() } else { c }));
                    assert!(phrase.push(' ') && (!upper || phrase.pop()));
                }
                assert_eq!(phrase.check_new(), Err(Weak::Listed), "{entry}");
                // Compared whole: one more character makes it another.
                assert!(phrase.push('~'));
                assert_eq!(phrase.check_new(), Ok(()), "{entry}");
            }
            assert!(entry.len() >= LEAST, "{entry}");
            assert!(!entry.contains(' ') && *entry == entry.to_ascii_lowercase());
        }
    }
}
