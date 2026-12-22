// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reading a JSON text that [`idl_rt::json::is_i_json`] has taken whole.
//!
//! The text's syntax is known to be good, so nothing here reports a syntax
//! error. But nothing relies on it either: on any other text every function
//! still ends, reads at most to the text's end, and never panics.
//!
//! A value inside an object or an array is found by passing over what comes
//! before it, so each level a reader goes down costs one more pass over
//! what is inside. The profile's own levels are few and fixed, and members
//! it doesn't know are passed over, never entered.

use core::fmt;

use idl_rt::{json::unescape, wire::is_text};

/// Counts work, in tests only.
#[cfg(feature = "testing")]
use crate::testing::step;
#[cfg(not(feature = "testing"))]
#[inline(always)]
fn step(_: usize) {}

/// One value of a checked text, without the whitespace around it.
#[derive(Clone, Copy)]
pub(crate) struct Value<'t>(&'t str);

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// The first place at or after `i` that isn't whitespace.
fn skip_space(t: &[u8], mut i: usize) -> usize {
    while t.get(i).is_some_and(|&b| is_space(b)) {
        i += 1;
        step(1);
    }
    i
}

/// The end of the string whose opening quote is at `i`.
fn string_end(t: &[u8], i: usize) -> usize {
    let start = i;
    let mut i = i + 1;
    while let Some(&b) = t.get(i) {
        i += match b {
            b'"' => {
                step(i - start);
                return i + 1;
            }
            // An escape's second octet is never the closing quote.
            b'\\' => 2,
            _ => 1,
        };
    }
    step(t.len() - start.min(t.len()));
    t.len()
}

/// The end of the value at `i`: always after `i`, or the text's end.
fn value_end(t: &[u8], i: usize) -> usize {
    match t.get(i) {
        None => t.len(),
        Some(b'"') => string_end(t, i),
        Some(b'{' | b'[') => {
            // Brackets are balanced and matched, so counting them is
            // enough. Those inside strings are passed over.
            let mut depth = 0usize;
            let mut i = i;
            while let Some(&b) = t.get(i) {
                step(1);
                match b {
                    b'"' => {
                        i = string_end(t, i);
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return i + 1;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            t.len()
        }
        Some(_) => {
            let rest = &t[i..];
            let n = rest
                .iter()
                .skip(1)
                .take_while(|&&b| !is_space(b) && !matches!(b, b',' | b':' | b']' | b'}'))
                .count();
            step(n + 1);
            i + 1 + n
        }
    }
}

impl<'t> Value<'t> {
    /// The value of a whole checked text.
    pub(crate) fn of(text: &'t str) -> Value<'t> {
        Value(text.trim_matches([' ', '\t', '\n', '\r']))
    }

    fn inside(self, open: char, close: char) -> Option<&'t str> {
        self.0.strip_prefix(open)?.strip_suffix(close)
    }

    /// An object's members, or None when it isn't an object.
    pub(crate) fn object(self) -> Option<Members<'t>> {
        self.inside('{', '}').map(|t| Members(Walk { t, i: 0 }))
    }

    /// An array's elements, or None when it isn't an array.
    pub(crate) fn array(self) -> Option<Elements<'t>> {
        self.inside('[', ']').map(|t| Elements(Walk { t, i: 0 }))
    }

    pub(crate) fn string(self) -> Option<Text<'t>> {
        self.inside('"', '"').map(Text)
    }

    pub(crate) fn bool(self) -> Option<bool> {
        match self.0 {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }
}

/// Walks the values inside an object or an array.
#[derive(Clone)]
struct Walk<'t> {
    t: &'t str,
    i: usize,
}

impl<'t> Walk<'t> {
    /// The next value, after whitespace and the one octet of punctuation
    /// before it, if there is any. It moves on by at least one octet.
    fn next(&mut self) -> Option<Value<'t>> {
        let t = self.t.as_bytes();
        let mut start = skip_space(t, self.i);
        if matches!(t.get(start), Some(b',' | b':')) {
            step(1);
            start = skip_space(t, start + 1);
        }
        let end = value_end(t, start).max(start);
        self.i = end;
        let v = self.t.get(start..end)?;
        (!v.is_empty()).then_some(Value(v))
    }
}

/// An object's members, in the order of the text.
#[derive(Clone)]
pub(crate) struct Members<'t>(Walk<'t>);

impl<'t> Iterator for Members<'t> {
    type Item = (Text<'t>, Value<'t>);

    fn next(&mut self) -> Option<Self::Item> {
        let name = self.0.next()?.string()?;
        Some((name, self.0.next()?))
    }
}

/// An array's elements.
#[derive(Clone)]
pub(crate) struct Elements<'t>(Walk<'t>);

impl<'t> Iterator for Elements<'t> {
    type Item = Value<'t>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

/// A string of an answer. It borrows the answer's text, where it may be
/// escaped, so it is read through its characters: [`Text::is`] compares it,
/// [`Text::copy_to`] writes it out, and `Display` prints it.
#[derive(Clone, Copy)]
pub struct Text<'t>(&'t str);

impl<'t> Text<'t> {
    /// Its characters, unescaped.
    pub fn chars(&self) -> impl Iterator<Item = char> + Clone + 't {
        unescape(self.0).inspect(|_| step(1))
    }

    /// Whether it is `s`.
    pub fn is(&self, s: &str) -> bool {
        self.chars().eq(s.chars())
    }

    /// Its length in octets of UTF-8, unescaped.
    pub fn octets(&self) -> usize {
        self.chars().map(char::len_utf8).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Writes it into `buf`, unescaped, or gives None when it doesn't fit.
    pub fn copy_to<'b>(&self, buf: &'b mut [u8]) -> Option<&'b str> {
        let mut n = 0;
        for c in self.chars() {
            n += c.encode_utf8(buf.get_mut(n..n + c.len_utf8())?).len();
        }
        core::str::from_utf8(&buf[..n]).ok()
    }

    /// Whether ASPIS's own strings may hold every character of it
    /// ([`is_text`]).
    pub(crate) fn is_wire_text(&self) -> bool {
        self.chars().all(|c| is_text(c.encode_utf8(&mut [0; 4])))
    }

    /// Its characters as exactly `N` ASCII octets.
    pub(crate) fn ascii<const N: usize>(&self) -> Option<[u8; N]> {
        let mut out = [0; N];
        let mut chars = self.chars();
        for o in &mut out {
            *o = u8::try_from(chars.next()?).ok().filter(u8::is_ascii)?;
        }
        chars.next().is_none().then_some(out)
    }

    /// The `u64` it spells: decimal digits, with no zero before others
    /// (the IDL's JSON mapping).
    pub(crate) fn number(&self) -> Option<u64> {
        let mut chars = self.chars();
        let mut v = u64::from(chars.next()?.to_digit(10)?);
        for c in chars {
            if v == 0 {
                return None;
            }
            v = v.checked_mul(10)?.checked_add(u64::from(c.to_digit(10)?))?;
        }
        Some(v)
    }
}

impl PartialEq for Text<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.chars().eq(other.chars())
    }
}

impl Eq for Text<'_> {}

impl fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write as _;
        self.chars().try_for_each(|c| f.write_char(c))
    }
}

impl fmt::Debug for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The text between its quotes holds no quote and no control
        // character but as an escape, so it prints as it stands.
        write!(f, "\"{}\"", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On a text that no check has passed, every walk still ends within the
    /// text and nothing panics.
    #[test]
    fn unchecked_text_ends_every_walk() {
        const PIECES: [&str; 14] = [
            "{", "}", "[", "]", "\"", "\\", ",", ":", " ", "a", "1", "\u{e9}", "\\u00", "true",
        ];
        let mut buf = [0u8; 64];
        let mut seed = 1u64;
        for _ in 0..200_000 {
            let mut n = 0;
            for _ in 0..12 {
                // SplitMix64's step, enough for picking pieces.
                seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = (seed ^ (seed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                let p = PIECES[((z ^ (z >> 31)) % 14) as usize].as_bytes();
                buf[n..n + p.len()].copy_from_slice(p);
                n += p.len();
            }
            let text = core::str::from_utf8(&buf[..n]).unwrap();
            let v = Value::of(text);
            if let Some(m) = v.object() {
                assert!(m.take(n + 1).count() <= n, "{text}");
            }
            if let Some(e) = v.array() {
                for v in e.take(n + 1) {
                    let _ = v.bool();
                    if let Some(s) = v.string() {
                        assert!(s.octets() <= n);
                        let _ = (s.number(), s.ascii::<3>(), s.is("a"));
                    }
                }
            }
            for i in 0..=n {
                let end = value_end(text.as_bytes(), i);
                assert!(end <= n && (end > i || i == n), "{text} at {i}");
            }
        }
    }
}
