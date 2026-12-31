// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Random batches against a simple document (`common/model.rs`).

mod common;

use aspis_display_svg::batch::{Sent, write};
use aspis_svg::{Bound, Document, Kind, Letters, ROOT, Refused, Size, limits::WORK};
use common::{
    ANY, Random,
    change::{Change, with_ops},
    letters::{Uneven, console},
    model::{Model, No},
    random, runs,
    same::compare,
    state, try_keep,
};

/// How far a run has come.
#[derive(Default)]
struct Tally {
    kept: usize,
    refused: usize,
    taken_back: usize,
    too_dear: usize,
    in_octets: usize,
}

fn run(seed: u64, batches: usize, letters: &dyn Letters, tally: &mut Tally) {
    let mut r = Random(seed);
    let size = Size {
        width: 640,
        height: 480,
    };
    let root = !r.one_in(4);
    let mut document = Document::new(size, root);
    let mut model = Model::new(size, root);
    for round in 0..batches {
        let when = format!("seed {seed}, round {round}");
        if r.one_in(30) {
            let size = Size {
                width: r.within(1, 2000) as u32,
                height: r.within(1, 2000) as u32,
            };
            document.resize(size, letters);
            model.size = size;
            compare(&document, &model, letters, &when);
        }
        let changes = random::batch(&mut r, &model);
        let when = format!("{when}: {changes:?}");
        let before = state(&document);
        // Only looked at, and never kept.
        if r.one_in(4) {
            with_ops(&changes, |ops| {
                drop(document.prepare(ops, ANY, letters));
            });
            assert_eq!(state(&document), before, "taken back, {when}");
            tally.taken_back += 1;
        }
        // None if a client can't say it, such as a class too many.
        let octets = with_ops(&changes, write).filter(|_| r.one_in(2));
        tally.in_octets += usize::from(octets.is_some());
        let is = if let Some(octets) = &octets {
            try_keep(&mut document, &Sent(octets), ANY, letters)
        } else {
            with_ops(&changes, |ops| try_keep(&mut document, ops, ANY, letters))
        };
        let was = model.clone();
        let expected = model.batch(&changes);
        match (is, expected) {
            // The model doesn't know what drawing costs.
            (
                Err(
                    refused @ Refused::Over {
                        bound: Bound::Work, ..
                    },
                ),
                Ok(()),
            ) => {
                tally.too_dear += 1;
                let end = octets.as_ref().map_or(changes.len(), Vec::len);
                assert_eq!(refused.at() as usize, end, "{when}");
                assert_eq!(state(&document), before, "{when}");
                model = was;
            }
            (Ok(price), Ok(())) => {
                tally.kept += 1;
                assert_eq!(price.octets, document.octets(), "{when}");
                assert_eq!(price.work, document.work(), "{when}");
                compare(&document, &model, letters, &when);
            }
            (Err(refused), Err((at, no))) => {
                tally.refused += 1;
                assert_eq!(state(&document), before, "{when}");
                // Where the operation starts, in what the batch counts.
                let place = if octets.is_some() {
                    with_ops(&changes[..at], |ops| write(ops).unwrap().len())
                } else {
                    at
                };
                assert_eq!(refused.at() as usize, place, "{when}: {refused:?}");
                let is = match refused {
                    Refused::Over { bound, maximum, .. } => No::Over(bound, maximum as usize),
                    Refused::Bad { problem, .. } => No::Bad(problem),
                    other => panic!("{when}: {other:?}"),
                };
                assert_eq!(is, no, "{when}");
                // Again it is no other.
                let again = with_ops(&changes, |ops| try_keep(&mut document, ops, ANY, letters));
                let again = again.err().map(|refused| refused.at() as usize);
                assert_eq!(again, Some(at), "the second time, {when}");
            }
            (is, expected) => panic!("{when}: {is:?}, and the model {expected:?}"),
        }
    }
    // Whatever way it came here, it is worked out as if it had been made in
    // one go. Only by another size it may have come past the most work.
    if document.work() > WORK {
        return;
    }
    let mut fresh = Document::new(model.size, root);
    with_ops(&model.anew(), |ops| {
        try_keep(&mut fresh, ops, ANY, letters).unwrap();
    });
    let (fresh, is) = (state(&fresh), state(&document));
    assert_eq!(fresh.tree, is.tree, "seed {seed}");
    assert_eq!(fresh.work, is.work, "seed {seed}");
}

#[test]
fn random_batches_give_the_tree_the_styles_and_the_boxes_of_a_simple_model() {
    let mut tally = Tally::default();
    let console = console();
    let runs = runs(120);
    for seed in 0..runs {
        let letters: &dyn Letters = if seed % 3 == 0 { &console } else { &Uneven };
        run(seed, 60, letters, &mut tally);
    }
    let each = |all: usize| all as u64 / runs;
    assert!(each(tally.kept) > 33, "{}", tally.kept);
    assert!(each(tally.refused) > 2, "{}", tally.refused);
    assert!(each(tally.taken_back) > 8, "{}", tally.taken_back);
    assert!(each(tally.in_octets) > 20, "{}", tally.in_octets);
}

/// The random batches would be worth little if they never met something.
#[test]
fn random_batches_reach_every_kind_and_every_change() {
    let mut r = Random(77);
    let size = Size {
        width: 640,
        height: 480,
    };
    let (mut kinds, mut drawn, mut changes) = (vec![], 0, [0; 8]);
    for _ in 0..80 {
        let mut model = Model::new(size, true);
        for _ in 0..60 {
            let batch = random::batch(&mut r, &model);
            if model.batch(&batch).is_err() {
                continue;
            }
            for change in &batch {
                changes[match change {
                    Change::Create(..) => 0,
                    Change::Set(..) => 1,
                    Change::Unset(..) => 2,
                    Change::Text(..) => 3,
                    Change::Insert(..) => 4,
                    Change::Remove(..) => 5,
                    Change::Sheet(..) => 6,
                    Change::Families(..) => 7,
                }] += 1;
            }
        }
        let seen = model.seen(&Uneven);
        for (handle, one) in &seen {
            if !one.covers.is_empty() {
                kinds.push(model.elements[handle].kind);
                drawn += usize::from(*handle != ROOT);
            }
        }
    }
    kinds.sort();
    kinds.dedup();
    assert!(changes.iter().all(|n| *n > 20), "{changes:?}");
    assert!(drawn > 100, "{drawn}");
    let never = [Kind::Svg, Kind::Group, Kind::Title, Kind::Desc];
    let all: Vec<_> = Kind::ALL.iter().filter(|k| !never.contains(k)).collect();
    assert_eq!(kinds.iter().collect::<Vec<_>>(), all);
}
