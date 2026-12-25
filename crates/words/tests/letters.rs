// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The table of what isn't typed or shown as it is, over every code point.

use aspis_log::text::clean;
use aspis_words::letters::{
    KEPT, UNSEEN, is_seen, is_sign, is_special, joined, kept, leans_back, leans_forward,
};
use unicode_width::UnicodeWidthChar;

fn every_char() -> impl Iterator<Item = char> {
    '\0'..=char::MAX
}

#[test]
fn the_table_is_in_order() {
    assert!(UNSEEN.iter().all(|(first, last)| first <= last));
    assert!(UNSEEN.windows(2).all(|two| two[0].1 < two[1].0));
}

#[test]
fn every_code_point_is_seen_or_in_the_table() {
    for c in every_char() {
        let code = u32::from(c);
        let listed = UNSEEN.iter().any(|(a, b)| (*a..=*b).contains(&code));
        assert_eq!(is_seen(c), !listed && code & 0xffff < 0xfffe, "{code:x}");
    }
}

/// What a log replaces is never let through: it is no stronger than this.
#[test]
fn no_weaker_than_a_logs() {
    for c in every_char() {
        assert!(clean(c) == c || !is_seen(c), "{:x}", u32::from(c));
    }
}

/// What `aspis-pad` marks, two blank hieroglyphs that it doesn't (`clean::MARKED`), and what it keeps because emoji
/// and some scripts need it. The crate isn't in this tree yet. Once it is, its
/// own table goes in here.
#[test]
fn no_weaker_than_a_pads() {
    let marked = [
        0x00, 0x08, 0x0a, 0x1f, 0x7f, 0x9f, 0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x17b4, 0x17b5,
        0x180e, 0x200b, 0x200e, 0x200f, 0x2028, 0x202e, 0x2060, 0x206f, 0x3164, 0xfdd0, 0xfdef,
        0xfeff, 0xffa0, 0xfff0, 0xfffb, 0xfffe, 0xffff, 0x13430, 0x1343f, 0x1bca0, 0x1bca3,
        0x13441, 0x13442, 0x1d173, 0x1d17a, 0xe0000, 0xe0fff, 0x10fffe, 0x10ffff,
    ];
    let joins = [0x200c, 0x200d, 0xfe00, 0xfe0f, 0x180b, 0x180d, 0x180f];
    for code in marked.into_iter().chain(joins) {
        assert!(!char::from_u32(code).is_some_and(is_seen), "{code:x}");
    }
}

/// By Unicode's own tables: no blank but the space is let through, and what has
/// no width is a mark that is seen on the character before it.
#[test]
fn nothing_unseen_is_missing() {
    let mut alone = Vec::new();
    for c in every_char().filter(|c| is_seen(*c)) {
        assert!(c == ' ' || !c.is_whitespace(), "{:x}", u32::from(c));
        assert!(!c.is_control(), "{:x}", u32::from(c));
        if c.width().unwrap_or(0) == 0 && !joined('a', c) && !joined(c, 'a') {
            alone.push(u32::from(c));
        }
        // Whatever needs another one to be seen is known to.
        let leans = leans_back(c) || leans_forward(c);
        assert!(c.width() != Some(0) || leans, "{:x}", u32::from(c));
    }
    // The later parts of Korean syllables, which join only the earlier ones.
    let korean = |code: &u32| (0x1161..=0x11ff).contains(code) || (0xd7b0..=0xd7fb).contains(code);
    alone.retain(|code| !korean(code));
    // And one sign that no text library joins to anything, U+A8FA. A field
    // always has it written out.
    assert_eq!(alone, [0xa8fa]);
    assert!(joined('\u{1112}', '\u{1161}') && joined('\u{1161}', '\u{11a8}'));
}

#[test]
fn few_characters_lean_forward() {
    let forward: Vec<char> = every_char().filter(|c| leans_forward(*c)).collect();
    assert!(forward.contains(&'\u{600}') && forward.len() < 100);
    assert!(forward.iter().all(|c| !c.is_ascii() && !leans_back(*c)));
    assert!(leans_back('\u{301}') && !leans_back('é') && !leans_back('字'));
}

/// The kept characters are those of the plan, each once, and all printable
/// ASCII. Whoever takes one away or adds one sees it here.
#[test]
fn the_kept_characters() {
    let all: String = KEPT.iter().map(|(signs, _)| *signs).collect();
    assert_eq!(all, ";&()<>*?%[]{}=^!~$\\`");
    for c in every_char() {
        assert_eq!(kept(c).is_some(), all.contains(c));
        assert_eq!(is_special(c), all.contains(c) || " '\"|#@".contains(c));
        assert!(!is_sign(c) || is_special(c));
    }
}
