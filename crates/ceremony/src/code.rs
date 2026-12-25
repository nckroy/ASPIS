// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The code that a person starts with (ADR 0099, rule 17). They type it once,
//! with their name, and then choose a passphrase.
//!
//! The ceremony draws the first administrator's, and the provider draws one
//! for each person whom an administrator adds, or who forgot the passphrase.
//! **Whoever has it first becomes that person.** The provider stores only its
//! hash, which is enough: nobody guesses 128 random bits, so it needs no salt
//! and no slow function, as a passphrase does.

use alloc::boxed::Box;
use core::{fmt, str};

use aspis_crypto::{Zeroizing, hash::Sha3_256};
use aspis_object_id::ObjectId;

/// How a code is written: an `x` for each hexadecimal digit, in lower case.
pub const FORM: &str = "xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx";

/// The octets of a code.
pub const CODE: usize = 16;
/// The digits of a code.
const DIGITS: usize = 2 * CODE;
/// What a code's hash begins with, so that it is no other hash.
const LABEL: &[u8] = b"aspis.login.code/1";

// The form has every digit.
const _: () = {
    let mut form = FORM.as_bytes();
    let mut digits = 0;
    while let [c, rest @ ..] = form {
        digits += (*c == b'x') as usize;
        form = rest;
    }
    assert!(digits == DIGITS);
};

/// A code: 16 random octets, which clear themselves and never print
/// themselves.
pub struct Code(Box<Zeroizing<[u8; CODE]>>);

impl Code {
    fn zeros() -> Self {
        Self(Box::new(Zeroizing::new([0; CODE])))
    }

    /// The code with these octets, which the caller drew. Zeros are refused,
    /// so that a buffer that nobody filled can't become a code (ADR 0069,
    /// rule 3).
    pub fn copied(octets: &[u8; CODE]) -> Option<Self> {
        let mut code = Self::zeros();
        code.0.copy_from_slice(octets);
        code.is_drawn().then_some(code)
    }

    /// The code that somebody typed: its 32 digits in either case. Spaces and
    /// hyphens don't count, wherever they are. `None` says nothing of what is
    /// wrong, and nobody should repeat what was typed.
    pub fn read(typed: &[u8]) -> Option<Self> {
        let mut code = Self::zeros();
        let mut digits = 0;
        for c in typed.iter().filter(|c| !matches!(c, b' ' | b'-')) {
            let digit = char::from(*c).to_digit(16)? as u8;
            // A digit too many has no place.
            let to = code.0.get_mut(digits / 2)?;
            *to = *to << 4 | digit;
            digits += 1;
        }
        (digits == DIGITS && code.is_drawn()).then_some(code)
    }

    /// Its text, in the form of [`FORM`].
    pub fn text(&self) -> Text {
        let mut text = Text(Box::new(Zeroizing::new([0; FORM.len()])));
        let mut digits = self.0.iter().flat_map(|octet| [octet >> 4, octet & 0xf]);
        for (to, form) in text.0.iter_mut().zip(FORM.bytes()) {
            *to = match form {
                b'x' => match digits.next() {
                    Some(digit @ 0..=9) => b'0' + digit,
                    Some(digit) => b'a' + (digit - 10),
                    // The form has no more digits than a code.
                    None => form,
                },
                between => between,
            };
        }
        text
    }

    /// What is stored of the code of this person: SHA3-256 over a label, the
    /// person's object ID and the code. So one person's code is no other's.
    pub fn hash(&self, person: &ObjectId) -> [u8; 32] {
        let mut hash = Sha3_256::new();
        hash.update(LABEL);
        hash.update(&person.octets());
        hash.update(&self.0[..]);
        hash.finalize()
    }

    fn is_drawn(&self) -> bool {
        self.0.iter().fold(0, |all, octet| all | octet) != 0
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Code(..)")
    }
}

/// A code's text, which clears itself and never prints itself. Whoever shows
/// it to its person asks for [`Text::as_str`].
pub struct Text(Box<Zeroizing<[u8; FORM.len()]>>);

impl Text {
    /// The text.
    pub fn as_str(&self) -> &str {
        // It is ASCII.
        str::from_utf8(&self.0[..]).unwrap_or_default()
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Text(..)")
    }
}
