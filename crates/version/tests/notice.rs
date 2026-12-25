// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The notice's words, and its layout at every width (ADR 0101).

use aspis_version::{COPYRIGHT, LEGEND, LEGEND_TITLE, NAME, WIDTH, lines};

/// The words that the project owner accepted on 2026-12-24.
const ACCEPTED: &str = "RIGHTS LEGEND. Use, duplication, modification or disclosure of this software, by the U.S. Government or anyone else, is subject to the Mozilla Public License 2.0. For the Government it is commercial computer software, provided under its public license (DFARS 227.7202-1, FAR 12.212).";

fn laid_out(width: usize) -> Vec<String> {
    // Broken code must fail here, not fill the memory.
    let lines: Vec<String> = lines(width).take(1000).map(|l| l.to_string()).collect();
    assert!(lines.len() < 1000, "no end at width {width}");
    lines
}

#[test]
fn the_legend_is_the_accepted_text() {
    assert_eq!(format!("{LEGEND_TITLE}. {LEGEND}"), ACCEPTED);
}

/// Whoever changes the years changes this file too, and so its own notice.
/// `xtask/src/years.rs` holds them to all the other files.
#[test]
fn the_copyright_line_has_the_sources_years() {
    let first = include_str!("../src/lib.rs").lines().next().unwrap();
    let holder = first
        .strip_prefix("// SPDX-FileCopyrightText: ")
        .expect("the first line is the copyright tag");
    assert_eq!(
        COPYRIGHT,
        format!("Copyright (c) {holder} and contributors")
    );
}

/// The layout splits at single spaces, and adds none.
#[test]
fn the_paragraphs_have_single_spaces() {
    for text in [NAME, COPYRIGHT, LEGEND_TITLE, LEGEND] {
        assert_eq!(text.split_whitespace().collect::<Vec<_>>().join(" "), text);
    }
}

#[test]
fn the_notice_at_its_own_width() {
    let (mut want, dashes) = (vec![NAME, COPYRIGHT], "-".repeat(71));
    want.extend([
        "                             RIGHTS LEGEND",
        "Use, duplication, modification or disclosure of this software, by the",
        "U.S. Government or anyone else, is subject to the Mozilla Public",
        "License 2.0. For the Government it is commercial computer software,",
        "provided under its public license (DFARS 227.7202-1, FAR 12.212).",
        &dashes,
    ]);
    assert_eq!(WIDTH, 71);
    assert_eq!(laid_out(WIDTH), want);
}

#[test]
fn no_word_is_lost_at_any_width() {
    assert_eq!(laid_out(0), Vec::<String>::new());
    let all = [NAME, COPYRIGHT, LEGEND_TITLE, LEGEND].join(" ");
    let longest = all.split(' ').map(|w| w.chars().count()).max().unwrap();
    for width in (1..=200).chain([1000]) {
        let lines = laid_out(width);
        let (dashes, text) = lines.split_last().unwrap();
        assert_eq!(*dashes, "-".repeat(width), "the last line at {width}");
        for l in &lines {
            assert!(l.chars().count() <= width, "too wide at {width}: {l:?}");
            assert_eq!(l.trim_end(), l, "spaces at the end at {width}");
            assert!(!l.is_empty(), "an empty line at {width}");
        }
        // Where every word fits, no word is cut. Elsewhere no letter is lost.
        if width >= longest {
            let words: Vec<_> = text.iter().flat_map(|l| l.split_whitespace()).collect();
            assert_eq!(words.join(" "), all, "the words at {width}");
        }
        let letters = |s: &str| s.replace(' ', "");
        assert_eq!(letters(&text.concat()), letters(&all), "at {width}");
    }
}

/// A line takes the next word whenever there is room for it.
#[test]
fn lines_are_filled() {
    for width in [40, 71, 80, 114, 200] {
        let lines = laid_out(width);
        let text = &lines[..lines.len() - 1];
        let start = text.iter().position(|l| l.starts_with("Use,")).unwrap();
        for pair in text[start..].windows(2) {
            let next = pair[1].split(' ').next().unwrap();
            let both = pair[0].chars().count() + 1 + next.chars().count();
            assert!(both > width, "{next:?} fits before its line at {width}");
        }
    }
}

#[test]
fn the_title_stands_in_the_middle() {
    for width in [LEGEND_TITLE.len(), 20, 40, 71, 80, 114, 200] {
        let lines = laid_out(width);
        let title = lines
            .iter()
            .find(|l| l.trim_start() == LEGEND_TITLE)
            .unwrap_or_else(|| panic!("no title at {width}"));
        let left = title.len() - LEGEND_TITLE.len();
        let right = width - title.len();
        assert!(right == left || right == left + 1, "{left}, {right}");
    }
}
