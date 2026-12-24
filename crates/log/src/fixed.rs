// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Lines of a server that holds secrets: words that stand in the program,
//! and integers.
//!
//! [`fixed!`](crate::fixed!) takes a text in quotation marks, with `{}` for
//! each integer, and nothing that is formatted: no string made while the
//! program runs, no array, no type with a `Debug` of its own. So a key can't
//! get into such a line by way of somebody's `{:?}`. **It is no proof:** an
//! integer can be a piece of a key. Never pass one that comes from a secret.

use core::fmt;

/// An integer in a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Number(i128);

macro_rules! from {
    ($($t:ty),*) => {$(
        impl From<$t> for Number {
            fn from(n: $t) -> Number {
                Number(n.into())
            }
        }
    )*};
}

from!(u8, u16, u32, u64, i8, i16, i32, i64);

impl From<usize> for Number {
    fn from(n: usize) -> Number {
        // At most 64 bits on every machine that ASPIS builds for.
        Number(n as i128)
    }
}

/// How many `{}` a text has. `None` if a brace stands for anything else.
pub const fn places(text: &str) -> Option<usize> {
    let text = text.as_bytes();
    let (mut at, mut found) = (0, 0);
    while at < text.len() {
        match text[at] {
            b'{' if at + 1 < text.len() && text[at + 1] == b'}' => {
                found += 1;
                at += 2;
            }
            b'{' | b'}' => return None,
            _ => at += 1,
        }
    }
    Some(found)
}

/// Whether a text has a `{}` for each of `numbers` integers, and no other
/// brace. [`fixed!`](crate::fixed!) doesn't build otherwise.
pub const fn fits(text: &str, numbers: usize) -> bool {
    matches!(places(text), Some(n) if n == numbers)
}

/// Such a line, for a log that isn't [`Log`](crate::Log) but has a method
/// `fixed`, which is all that [`fixed!`](crate::fixed!) calls.
#[derive(Clone, Copy, Debug)]
pub struct Filled<'a> {
    pub text: &'static str,
    pub numbers: &'a [Number],
}

impl fmt::Display for Filled<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        render(f, self.text, self.numbers)
    }
}

/// Writes the text with its integers.
pub(crate) fn render(
    to: &mut impl fmt::Write,
    text: &'static str,
    numbers: &[Number],
) -> fmt::Result {
    let mut numbers = numbers.iter();
    for (i, words) in text.split("{}").enumerate() {
        if i > 0 {
            match numbers.next() {
                Some(Number(n)) => write!(to, "{n}")?,
                None => to.write_str("{}")?,
            }
        }
        to.write_str(words)?;
    }
    Ok(())
}
