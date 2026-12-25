// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which characters can't be typed or shown as they are, and which are kept for
//! later.

use unicode_segmentation::GraphemeCursor;
use unicode_width::UnicodeWidthChar;

/// Code points that nobody sees, or that look like something else, from the
/// first to the last of each row. **One table for both ways:** what a written
/// field has as `@:0a` is what a typed line may only have so.
///
/// It has all that `aspis-log` replaces and all that `aspis-pad` marks. More
/// strict than those, it has joiners and variation selectors too: with one of
/// them in it, a name looks like another name.
///
/// Characters that Unicode hasn't given to anything aren't here, since the next
/// version of Unicode may give them.
pub const UNSEEN: &[(u32, u32)] = &[
    // Control characters. The tab too: it stands between two fields.
    (0x0000, 0x001f),
    // More of them, and a blank that isn't a space.
    (0x007f, 0x00a0),
    // A hyphen that shows only at a line's end, and a joiner without effect.
    (0x00ad, 0x00ad),
    (0x034f, 0x034f),
    // The writing's direction.
    (0x061c, 0x061c),
    // Letters that are blank, and a blank.
    (0x115f, 0x1160),
    (0x1680, 0x1680),
    (0x17b4, 0x17b5),
    // Variation selectors, and between them a mark without a width.
    (0x180b, 0x180f),
    // Blanks of every width, the joiner, the non-joiner, and the writing's
    // direction.
    (0x2000, 0x200f),
    // Ends of a line and of a paragraph, the writing's direction, a blank.
    (0x2028, 0x202f),
    // A blank, signs that nobody sees, the writing's direction.
    (0x205f, 0x206f),
    // A pattern of Braille without a dot, and two more blanks.
    (0x2800, 0x2800),
    (0x3000, 0x3000),
    (0x3164, 0x3164),
    // Noncharacters, which wire text can't have (ADR 0062, rule 4). The last
    // two of each plane are in `is_seen`.
    (0xfdd0, 0xfdef),
    // Variation selectors.
    (0xfe00, 0xfe0f),
    // The byte order mark, and a blank letter.
    (0xfeff, 0xfeff),
    (0xffa0, 0xffa0),
    // Notes between lines, a place for an object, and U+FFFD. A pad puts that
    // one where it left something out, so a name with it in it is another name
    // than the one that was meant.
    (0xfff0, 0xffff),
    // How to put hieroglyphs together, two blanks among them, and shorthand.
    (0x13430, 0x1343f),
    (0x13441, 0x13442),
    (0x1bca0, 0x1bca3),
    // Music: a note without a head, and how notes hang together.
    (0x1d159, 0x1d159),
    (0x1d173, 0x1d17a),
    // Tags, which can hide a text in a text, and more selectors.
    (0xe0000, 0xe0fff),
];

/// Whether a person sees `c` and can tell it from others, so that it stands for
/// itself in a line and in a field.
pub fn is_seen(c: char) -> bool {
    let code = u32::from(c);
    // Nearly all that is written.
    if (0x20..0x7f).contains(&code) {
        return true;
    }
    let row = UNSEEN.partition_point(|(_, last)| *last < code);
    let unseen = UNSEEN.get(row).is_some_and(|(first, _)| *first <= code);
    !unseen && code & 0xfffe != 0xfffe
}

/// What stands between two words.
pub fn is_blank(c: char) -> bool {
    matches!(c, ' ' | '\t')
}

/// Characters that a plain word can't have, and what they are kept for: they
/// had that meaning on Apollo, and are to have it here. The last three meant
/// nothing there, and are kept so that nobody gets used to them.
pub const KEPT: &[(&str, &str)] = &[
    (";", "several commands on a line"),
    ("&", "commands in the background"),
    ("()", "commands in a group"),
    ("<>", "input and output of files"),
    ("*?%[]{}=", "patterns for names"),
    ("^!", "variables"),
    ("~", "your own directory"),
    ("$\\`", "later"),
];

/// What `c` is kept for, if it is.
pub fn kept(c: char) -> Option<&'static str> {
    let row = KEPT.iter().find(|(signs, _)| signs.contains(c));
    row.map(|(_, what)| *what)
}

/// Whether an `@` makes `c` an ordinary character, wherever it stands. `-` at a
/// word's beginning, `:` and the three dots are the reader's own matter.
pub fn is_special(c: char) -> bool {
    matches!(c, ' ' | '\'' | '"' | '|' | '#' | '@') || kept(c).is_some()
}

/// The signs that a field and a text in `"…"` have with an `@` before them.
pub fn is_sign(c: char) -> bool {
    matches!(c, '@' | '"' | '^')
}

/// Whether a person sees `a` and `b` as one character.
pub fn joined(a: char, b: char) -> bool {
    let mut octets = [0; 8];
    let first = a.encode_utf8(&mut octets).len();
    let second = octets
        .get_mut(first..)
        .map_or(0, |rest| b.encode_utf8(rest).len());
    let both = octets.get(..first + second).unwrap_or(&[]);
    let both = core::str::from_utf8(both).unwrap_or("");
    GraphemeCursor::new(first, both.len(), true).is_boundary(both, 0) == Ok(false)
}

/// Whether `c` needs the character before it to be seen, or changes how that
/// one looks: a mark over a letter, and the later parts of a Korean syllable.
pub fn leans_back(c: char) -> bool {
    !c.is_ascii() && (joined('a', c) || c.width().unwrap_or(0) == 0 && !leans_forward(c))
}

/// Whether `c` joins the character after it, whatever that is, as a few signs
/// before numbers do. Some of them can't be seen without it.
pub fn leans_forward(c: char) -> bool {
    !c.is_ascii() && joined(c, 'a')
}
