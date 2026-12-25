// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The line that a passphrase is typed into. It is dm's own, for its login and
//! lock pad, and no part of a pad: **no function leads from here to a
//! transcript, a copy or an input line.**

use core::fmt;

use aspis_seal::phrase::Phrase;

/// A passphrase while it is typed. What can be seen of it is how many
/// characters it has.
///
/// It has no cursor, no mark, no way back and no earlier lines. It is wiped
/// when it is cleared or dropped, and it can't be copied:
///
/// ```compile_fail,E0277
/// fn copied<T: Clone>(_: T) {}
/// copied(aspis_pad::secret::SecretLine::new());
/// ```
///
/// Nor printed:
///
/// ```compile_fail,E0277
/// fn printed<T: core::fmt::Display>(_: T) {}
/// printed(aspis_pad::secret::SecretLine::new());
/// ```
///
/// Nor put into an input line:
///
/// ```compile_fail,E0308
/// fn pasted(line: &aspis_pad::secret::SecretLine, input: &mut aspis_pad::input::Input) {
///     let _ = input.paste(line);
/// }
/// ```
///
/// And it is handed over once:
///
/// ```compile_fail,E0382
/// let line = aspis_pad::secret::SecretLine::new();
/// let phrase = line.finish();
/// let again = line.finish();
/// ```
pub struct SecretLine {
    phrase: Phrase,
    dots: usize,
}

impl SecretLine {
    #[expect(clippy::new_without_default, reason = "an empty one is no value")]
    pub fn new() -> Self {
        Self {
            phrase: Phrase::new(),
            dots: 0,
        }
    }

    /// What a key types. `false`, and nothing changes, if a passphrase can't
    /// have it: it has printable ASCII characters and spaces alone. dm has to
    /// say so, or somebody types on with a letter less.
    pub fn type_text(&mut self, text: &str) -> bool {
        if !text.chars().all(|c| (' '..='~').contains(&c)) {
            return false;
        }
        for c in text.chars() {
            self.dots += usize::from(self.phrase.push(c));
        }
        true
    }

    /// Takes the last character back. `false` if there is none.
    pub fn back(&mut self) -> bool {
        let back = self.phrase.pop();
        self.dots -= usize::from(back && self.dots > 0);
        back
    }

    pub fn clear(&mut self) {
        while self.back() {}
    }

    /// How many characters were typed, for as many dots. That can be more than
    /// a passphrase has: one that is too long is refused later, and not cut.
    pub fn dots(&self) -> usize {
        self.dots
    }

    /// Hands the passphrase over.
    pub fn finish(self) -> Phrase {
        self.phrase
    }
}

/// Not even how long it is.
impl fmt::Debug for SecretLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretLine(..)")
    }
}
