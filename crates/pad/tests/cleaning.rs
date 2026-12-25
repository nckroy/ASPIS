// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is kept of a text that comes in.

mod common;

use aspis_log::text::clean as log_clean;
use aspis_pad::{
    clean::{Cleaned, LineEnds, MARKED, clean, cleaned, one_line},
    cluster::is_boundary,
    taste::MARK,
};
use common::{Choose, Rng, octets, runs};
use unicode_width::UnicodeWidthChar;

fn every_char() -> impl Iterator<Item = char> {
    '\0'..=char::MAX
}

fn kept(text: &[u8]) -> String {
    let all: Cleaned = cleaned(text, LineEnds::Kept);
    all.collect()
}

fn marked(text: &[u8]) -> String {
    cleaned(text, LineEnds::Marked).collect()
}

#[test]
fn the_table_is_in_order() {
    assert!(MARKED.iter().all(|(first, last)| first <= last));
    assert!(MARKED.windows(2).all(|two| two[0].1 < two[1].0));
}

/// Every code point, by itself: the table's own rows, control characters and
/// noncharacters by Rust's and Unicode's definitions, and nothing else.
#[test]
fn every_code_point_stays_or_is_marked() {
    for c in every_char() {
        let code = u32::from(c);
        let listed = MARKED.iter().any(|(a, b)| (*a..=*b).contains(&code));
        let last_two = code & 0xffff >= 0xfffe;
        let cleaned = clean(c);
        assert_eq!(
            cleaned,
            if listed || last_two { MARK } else { c },
            "{code:x}"
        );
        assert!(!c.is_control() || c == '\t' || cleaned == MARK, "{code:x}");
        // Once is enough.
        assert_eq!(clean(cleaned), cleaned);
    }
}

/// A log and a pad differ in what stands for a character, and never in that
/// the pad lets one through that a log doesn't. Only the tab is one.
#[test]
fn no_weaker_than_a_logs() {
    for c in every_char() {
        if log_clean(c) != c {
            assert!(clean(c) == MARK || c == '\t', "{:x}", u32::from(c));
        }
    }
}

/// What can't be seen is marked, apart from the few that join: the code points
/// that Unicode 18.0.0 lists as Default_Ignorable_Code_Point.
#[test]
fn nothing_hides() {
    let stays = |code| matches!(code, 0x200c | 0x200d | 0xfe00..=0xfe0f | 0x180b..=0x180d | 0x180f);
    let ignorable = [
        (0xad, 0xad),
        (0x34f, 0x34f),
        (0x61c, 0x61c),
        (0x115f, 0x1160),
        (0x17b4, 0x17b5),
        (0x180b, 0x180f),
        (0x200b, 0x200f),
        (0x202a, 0x202e),
        (0x2060, 0x206f),
        (0x3164, 0x3164),
        (0xfe00, 0xfe0f),
        (0xfeff, 0xfeff),
        (0xffa0, 0xffa0),
        (0xfff0, 0xfff8),
        (0x1bca0, 0x1bca3),
        (0x1d173, 0x1d17a),
        (0xe0000, 0xe0fff),
    ];
    for code in ignorable.iter().flat_map(|(a, b)| *a..=*b) {
        let c = char::from_u32(code).unwrap();
        assert_eq!(clean(c) == c, stays(code), "{code:x}");
        assert!(c.width() != Some(1), "{code:x}");
    }
}

#[test]
fn an_escape_sequence_is_text() {
    assert_eq!(
        marked(b"\x1b[31mred\x1b[0m\x07"),
        "\u{fffd}[31mred\u{fffd}[0m\u{fffd}"
    );
    assert_eq!(
        marked("a\u{202e}b\u{2028}c\td".as_bytes()),
        "a\u{fffd}b\u{fffd}c\td"
    );
}

#[test]
fn a_line_end_is_one_only_in_typed_text() {
    let text = b"a\nb\r\nc\rd\r\r\n\n";
    assert_eq!(kept(text), "a\nb\nc\u{fffd}d\u{fffd}\n\n");
    assert_eq!(
        marked(text),
        "a\u{fffd}b\u{fffd}\u{fffd}c\u{fffd}d\u{fffd}\u{fffd}\u{fffd}\u{fffd}"
    );
    assert_eq!(kept(b"a\r"), "a\u{fffd}");
    assert_eq!(kept(b"a\r\xff\n"), "a\u{fffd}\u{fffd}\n");
}

/// Text cut at every octet: each broken part is one mark, and the whole
/// characters around it stay.
#[test]
fn broken_utf_8_is_marked() {
    let text = "aé漢🙂z";
    for cut in 0..=text.len() {
        let (before, after) = text.as_bytes().split_at(cut);
        for part in [before, after] {
            assert_eq!(marked(part), String::from_utf8_lossy(part), "{cut}");
        }
    }
    for octet in 0x80..=0xff_u8 {
        assert_eq!(marked(&[b'a', octet, b'b']), "a\u{fffd}b");
    }
    // A surrogate, a form that is too long, and one past the last code point.
    for bad in [&b"\xed\xa0\x80"[..], b"\xc0\xaf", b"\xf4\x90\x80\x80"] {
        let marks = marked(bad);
        assert!(marks.chars().all(|c| c == MARK) && !marks.is_empty());
    }
}

#[test]
fn any_octets_become_clean_text() {
    for seed in 0..runs(5_000) {
        let rng = &mut Rng(seed);
        let dirty = octets(rng, 30);
        let plain: String = String::from_utf8_lossy(&dirty).chars().map(clean).collect();
        assert_eq!(marked(&dirty), plain, "seed {seed}");
        let kept = kept(&dirty);
        assert!(kept.chars().all(|c| c == '\n' || clean(c) == c));
        // Clean text stays as it is.
        assert_eq!(
            cleaned(kept.as_bytes(), LineEnds::Kept).collect::<String>(),
            kept
        );

        let most = rng.below(40);
        let title = one_line(&dirty, most).unwrap();
        assert!(title.text.len() <= most, "seed {seed}");
        assert!(
            title
                .text
                .chars()
                .all(|c| c != '\t' && c != '\n' && clean(c) == c)
        );
        let whole = plain.replace('\t', " ");
        assert!(whole.starts_with(&title.text) && is_boundary(&whole, title.text.len()));
        assert_eq!(title.cut, title.text != whole, "seed {seed}");
        // It is cut only where the next character doesn't fit.
        assert!(!title.cut || aspis_pad::cluster::next(&whole, title.text.len()) > most);
    }
}

#[test]
fn a_title_of_any_size_can_be_asked_for() {
    let title = one_line(b"pad\t1\n", usize::MAX).unwrap();
    assert_eq!((title.text.as_str(), title.cut), ("pad 1\u{fffd}", false));
    assert_eq!(one_line("漢".as_bytes(), 0).unwrap().text, "");
    assert!(one_line(b"", 0).unwrap().text.is_empty());
}
