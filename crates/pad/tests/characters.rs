// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person sees as one character: boundaries, columns, and that no text
//! makes a walk stand still, disagree with itself, or take more than linear
//! time.

mod common;

use aspis_pad::{
    cluster::{before, ceil, clusters, floor, is_boundary, next, width},
    limits::{CLUSTER_CHARS, CLUSTER_OCTETS},
    taste::TAB_STOP,
};
use common::{Rng, boundaries, runs, text};
use unicode_segmentation::{GraphemeCursor, GraphemeIncomplete};

/// The characters of a text, with their columns.
fn seen(text: &str) -> Vec<(&str, usize)> {
    clusters(text, 0).map(|c| (c.text, c.columns)).collect()
}

#[test]
fn a_person_sees_one_character() {
    for (one, columns) in [
        ("a", 1),
        ("e\u{301}", 1),
        ("漢", 2),
        ("한", 2),
        ("\u{1112}\u{1161}\u{11ab}", 2),
        ("🙂", 2),
        ("👍🏽", 2),
        ("👩\u{200d}👩\u{200d}👧\u{200d}👦", 2),
        ("👩🏽\u{200d}❤\u{fe0f}\u{200d}💋\u{200d}👨🏽", 2),
        ("🇳🇱", 2),
        ("❤\u{fe0f}", 2),
        ("1\u{fe0f}\u{20e3}", 2),
        ("क्षि", 2),
        ("\u{17d8}", 2),
    ] {
        assert_eq!(seen(one), [(one, columns)], "{one:?}");
        assert!(one.len() <= CLUSTER_OCTETS && one.chars().count() <= CLUSTER_CHARS);
    }
    // Four flags, and a half one behind them.
    assert_eq!(seen("🇳🇱🇧🇪🇳🇱🇧🇪🇳").len(), 5);
}

#[test]
fn text_that_runs_from_right_to_left_keeps_its_order() {
    let text = "abc שלום مرحبا";
    let all: Vec<_> = clusters(text, 0).collect();
    assert_eq!(all.len(), text.chars().count());
    for (column, (c, letter)) in all.iter().zip(text.chars()).enumerate() {
        assert_eq!((c.column, c.columns), (column, 1));
        assert_eq!(c.text, letter.to_string());
    }
}

/// A mark at a text's beginning takes a column, and is shown as the mark for
/// what can't be seen.
#[test]
fn a_mark_without_a_letter_is_seen() {
    for mark in ["\u{301}", "\u{200d}", "\u{fe0f}", "\u{1161}"] {
        let all: Vec<_> = clusters(mark, 3).collect();
        assert_eq!(all.len(), 1);
        assert_eq!((all[0].column, all[0].columns), (3, 1), "{mark:?}");
        assert!(all[0].unseen, "{mark:?}");
    }
    assert!(clusters("e\u{301}漢 \t", 0).all(|c| !c.unseen));
}

#[test]
fn a_tab_goes_to_the_next_stop() {
    for column in 0..3 * TAB_STOP {
        let c = clusters("\tb", column).nth(1).unwrap();
        assert_eq!(c.column, (column / TAB_STOP + 1) * TAB_STOP);
    }
    assert_eq!(width("漢\ta", 0), TAB_STOP + 1);
}

/// One letter with very many marks is cut, and every part but the first is
/// seen as a mark of its own.
#[test]
fn a_character_without_an_end_is_cut() {
    for (mark, long) in [("\u{301}", 2), ("\u{1f3fd}", 4), ("\u{200d}", 3)] {
        let text = format!("🙂{}", mark.repeat(100_000));
        let mut at = 0;
        let mut parts = 0;
        for c in clusters(&text, 0) {
            assert_eq!(c.at, at);
            assert!(c.text.len() <= CLUSTER_OCTETS);
            assert!(c.text.chars().count() <= CLUSTER_CHARS);
            assert_eq!(c.unseen, at > 0 && long < 4, "at {at}");
            at = c.end();
            parts += 1;
        }
        assert_eq!(at, text.len());
        assert_eq!(parts, 100_001_usize.div_ceil(CLUSTER_CHARS));
        // One question about its end, too.
        assert_eq!(next(&text, before(&text, text.len())), text.len());
    }
}

/// Forward, backward and by the plain way give the same places.
#[test]
fn every_way_agrees() {
    for seed in 0..runs(1_000) {
        let rng = &mut Rng(seed);
        let text = text(rng, 24);
        let all = boundaries(&text);

        let ends: Vec<_> = clusters(&text, 0).map(|c| c.end()).collect();
        assert_eq!(ends, all[1..], "seed {seed}");
        let mut at = text.len();
        for b in all.iter().rev() {
            assert_eq!(at, *b, "seed {seed}");
            at = before(&text, at);
        }
        for at in 0..=text.len() + 1 {
            let on = all.contains(&at);
            assert_eq!(is_boundary(&text, at), on, "seed {seed} at {at}");
            assert_eq!(floor(&text, at), common::floor(&text, at), "seed {seed}");
            assert_eq!(ceil(&text, at), common::ceil(&text, at), "seed {seed}");
            if on {
                let after = all.iter().find(|b| **b > at);
                assert_eq!(next(&text, at), *after.unwrap_or(&text.len()));
            }
        }
        // Columns add up, and nobody has none.
        let mut column = 5;
        for c in clusters(&text, 5) {
            assert_eq!(c.column, column, "seed {seed}");
            assert!((1..=2).contains(&c.columns) || c.text == "\t");
            column += c.columns;
        }
        assert_eq!(width(&text, 5), column - 5);
    }
}

/// How often a walk asks for a part of 64 octets of the text, forward or
/// back.
fn parts_read(text: &str) -> usize {
    let part = |from: usize| {
        let from = text.floor_char_boundary(from);
        (from, &text[from..text.floor_char_boundary(from + 64)])
    };
    let mut cursor = GraphemeCursor::new(0, text.len(), true);
    let mut here = part(0);
    let mut read = 1;
    // No walk that is linear comes near this bound.
    while read <= text.len() {
        match cursor.next_boundary(here.1, here.0) {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(GraphemeIncomplete::NextChunk) => {
                here = part(here.0 + here.1.len());
                read += 1;
            }
            Err(GraphemeIncomplete::PreContext(end)) => {
                let from = text.floor_char_boundary(end.saturating_sub(64));
                cursor.provide_context(&text[from..end], from);
                read += 1;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    read
}

/// The library under the walk looks back in some texts: how many flags came
/// before, or whether a joiner has an emoji before it. It never does so for
/// the same octets again and again. Counted in parts that it reads, and not
/// by the clock.
#[test]
fn a_walk_takes_linear_time() {
    for piece in [
        "a",
        "🇳",
        "\u{301}",
        "🙂\u{200d}",
        "\u{301}\u{200d}🙂",
        "क\u{94d}",
        "\u{94d}\u{300}क",
        "\u{600}",
        "漢",
    ] {
        let text = piece.repeat((64 << 10) / piece.len());
        let read = parts_read(&text);
        assert!(read <= 4 * (text.len() / 60 + 2), "{piece:?}: {read}");
    }
    let marks = format!("🙂{}\u{200d}🙂", "\u{301}".repeat(30_000));
    assert!(parts_read(&marks) <= 4 * (marks.len() / 60 + 2));
}
