// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded lines, read by the parser and by a slow and plain one that was
//! written from the rules' text alone: the same words, and the same first fault
//! at the same place.

mod common;

use aspis_words::parse::{parse, parse_cut};
use common::{
    Rng, line, runs,
    slow::{fast, slow},
};

#[test]
fn both_read_the_same() {
    let (mut good, mut bad) = (0, std::collections::HashSet::new());
    for seed in 0..runs(60_000) {
        let rng = &mut Rng(seed);
        let most = [3, 6, 12][rng.below(3)];
        let line = ["ld ", "ld ", "", "ld x|"][rng.below(4)].to_string() + &line(rng, most);
        let read = fast(&line);
        assert_eq!(read, slow(&line), "seed {seed}: {line:?}");
        match read {
            Ok(_) => good += 1,
            Err((what, at)) => {
                // Its place is in the line, and between two characters.
                assert!(line.get(at).is_some(), "seed {seed}: {line:?}");
                bad.insert(std::mem::discriminant(&what));
            }
        }
    }
    // Lines of both kinds, and all faults but the bounds', memory's and the
    // cursor's.
    assert!(good > 5_000 && bad.len() == 17, "{good} {}", bad.len());
}

/// What is in front of a cursor says the same as the whole line did, for each
/// word that the cursor has passed.
#[test]
fn a_cut_line_keeps_its_words() {
    for seed in 0..runs(3_000) {
        let line = "ld ".to_string() + &line(&mut Rng(seed), 8);
        let Ok(whole) = parse(&line) else { continue };
        for (at, _) in line.char_indices() {
            let Ok(cut) = parse_cut(&line[..at]) else {
                continue;
            };
            let words = |line: &aspis_words::parse::Line| {
                let words = line.commands.iter().flat_map(|c| c.words.clone());
                words.filter(|w| w.at.end < at).collect::<Vec<_>>()
            };
            assert_eq!(
                words(&cut.line),
                words(&whole),
                "seed {seed}: {line:?} {at}"
            );
        }
    }
}
