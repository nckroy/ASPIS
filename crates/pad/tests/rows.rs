// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A text in rows of cells, against a plain layout of one character after
//! another.

mod common;

use aspis_pad::{
    limits::{LEAST_COLUMNS, MOST_COLUMNS},
    rows::{Layout, Row, rows},
};
use common::{Choose, Rng, runs, text};

#[test]
fn every_place_has_a_cell() {
    let mut wrapped = 0;
    for seed in 0..runs(2_000) {
        let rng = &mut Rng(seed);
        let mut text = text(rng, 20);
        for _ in 0..rng.below(4) {
            text += "\n";
            text += &common::text(rng, 20);
        }
        let columns = if rng.one_in(3) {
            1 + rng.below(4)
        } else {
            1 + rng.below(40)
        };
        let wraps = !rng.one_in(4);
        let layout = Layout::new(columns, rng.below(12), wraps);
        assert!((LEAST_COLUMNS..=MOST_COLUMNS).contains(&layout.columns()));
        assert!(layout.indent() <= layout.columns() / 2);

        let cells = common::cells(&text, layout.columns(), layout.indent(), wraps);
        let all: Vec<Row> = rows(&text, layout).collect();
        assert_eq!(all.len(), cells.last().unwrap().1 + 1, "seed {seed}");
        wrapped += usize::from(all.iter().any(|r| !r.ends));
        for (at, nth, column) in &cells {
            assert!(!wraps || *column < layout.columns(), "seed {seed}");
            let holding: Vec<_> = (0..all.len()).filter(|n| all[*n].holds(*at)).collect();
            assert_eq!(holding, [*nth], "seed {seed} at {at}");
            let row = &all[*nth];
            assert_eq!(row.column_of(&text, &layout, *at), *column, "seed {seed}");
            assert_eq!(row.at_column(&text, &layout, *column), *at, "seed {seed}");
        }
        for (nth, row) in all.iter().enumerate() {
            let here = || cells.iter().filter(|c| c.1 == nth);
            assert_eq!(row.is_empty(), here().count() == 0);
            if row.is_empty() {
                assert!(nth == 0 && layout.indent() > 0);
                continue;
            }
            // Any column gives the last place that begins at or before it.
            let column = rng.below(50);
            let nearest = here().rfind(|c| c.2 <= column).or(here().next()).unwrap();
            assert_eq!(row.at_column(&text, &layout, column), nearest.0);
        }
    }
    assert!(wrapped > 500);
}

#[test]
fn a_full_row_has_an_empty_one_after_it() {
    let layout = Layout::new(4, 2, true);
    let all: Vec<_> = rows("ab\ncdef\n", layout)
        .map(|r| (r.text, r.column, r.ends))
        .collect();
    assert_eq!(
        all,
        [
            (0..2, 2, false),
            (2..2, 0, true),
            (3..7, 0, false),
            (7..7, 0, true),
            (8..8, 0, true),
        ]
    );
    assert_eq!(rows("", layout).count(), 1);
    // A wide character doesn't fit in one cell.
    assert_eq!(rows("abc漢", Layout::new(4, 0, true)).count(), 2);
}

/// Many rows of one line, without looking at the line anew for each.
#[test]
fn a_line_of_any_length_ends() {
    for piece in ["🇳", "\u{301}", "a", "漢", "\t", "\n"] {
        let text = piece.repeat((64 << 10) / piece.len());
        let mut at = 0;
        for row in rows(&text, Layout::new(0, usize::MAX, true)) {
            assert_eq!(row.text.start, at);
            at = row.text.end + usize::from(piece == "\n" && row.text.end < text.len());
        }
        assert_eq!(at, text.len());
    }
}
