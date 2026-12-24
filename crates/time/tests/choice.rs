// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a realm's sources agree on ([`majority`]; ADR 0088, rule 6): every
//! way to give up to five answers from a small set of spans, in every order,
//! against a plain count of the moments, and the limits by hand. The public
//! servers' choice, over the same search, is `aspis-nts`'s to test.

mod common;

use aspis_time::{
    choice::{Agreed, Answer, BadList, LISTS, common as shared, majority},
    clock::PPM,
};
use common::S;

fn says(server: usize, earliest: i128, latest: i128) -> Answer {
    Answer {
        server,
        earliest,
        latest,
        at: 5,
    }
}

fn agree(list: usize, answers: &[Answer]) -> Option<(i128, i128)> {
    let agreed = majority(answers, list).unwrap()?;
    Some((agreed.earliest, agreed.latest))
}

/// The spans that the answers are taken from: apart, touching in one moment,
/// one in another, and one over most.
const SPANS: [(i128, i128); 6] = [(0, 2), (2, 3), (4, 6), (5, 5), (7, 9), (1, 8)];

/// The first and the last moment that more than half of the list have, by a
/// count of who has each.
fn counted(list: usize, answers: &[Answer]) -> Option<(i128, i128)> {
    let has = |t: i128| {
        let mut who = [0; 8];
        for a in answers {
            if a.earliest <= t && t <= a.latest {
                who[a.server] = 1;
            }
        }
        2 * who[..list].iter().sum::<usize>() > list
    };
    let mut times = (-1..=10).filter(|t| has(*t));
    let first = times.next()?;
    Some((first, times.next_back().unwrap_or(first)))
}

/// Each source of the list answers with one of the spans or not at all. The
/// order is turned and mirrored here, which moves each answer to each place.
/// The next test has every order.
#[test]
fn it_is_what_a_count_of_the_moments_finds() {
    let (mut some, mut none) = (0_u32, 0_u32);
    for list in LISTS {
        for n in 0..7_usize.pow(list as u32) {
            let answers: Vec<_> = (0..list)
                .filter_map(|i| {
                    let (a, b) = *SPANS.get(n / 7_usize.pow(i as u32) % 7)?;
                    Some(says(i, a, b))
                })
                .collect();
            let want = counted(list, &answers);
            *(if want.is_some() { &mut some } else { &mut none }) += 1;
            for turn in 0..answers.len().max(1) {
                let mut order = answers.clone();
                order.rotate_left(turn);
                assert_eq!(agree(list, &order), want, "{list}: {order:?}");
                order.reverse();
                assert_eq!(agree(list, &order), want, "{list}: {order:?}");
            }
        }
    }
    println!("{some} agree, {none} don't");
    assert!(some > 1_000 && none > 1_000);
}

/// Every order of up to five answers, each from three of the spans.
#[test]
fn the_order_makes_no_difference() {
    fn orders(rest: &mut Vec<Answer>, done: &mut Vec<Answer>, see: &mut impl FnMut(&[Answer])) {
        if rest.is_empty() {
            return see(done);
        }
        for i in 0..rest.len() {
            let a = rest.remove(i);
            done.push(a);
            orders(rest, done, see);
            done.pop();
            rest.insert(i, a);
        }
    }
    let mut seen = 0;
    for list in LISTS {
        for n in 0..4_usize.pow(list as u32) {
            let mut answers: Vec<_> = (0..list)
                .filter_map(|i| {
                    let (a, b) = *[(0, 2), (2, 3), (1, 8)].get(n / 4_usize.pow(i as u32) % 4)?;
                    Some(says(i, a, b))
                })
                .collect();
            let want = counted(list, &answers);
            orders(&mut answers, &mut Vec::new(), &mut |order| {
                assert_eq!(agree(list, order), want, "{list}: {order:?}");
                seen += 1;
            });
        }
    }
    assert!(seen > 29_160, "{seen}");
}

#[test]
fn a_list_has_one_three_or_five_sources() {
    let answers = [says(0, 0, 1), says(1, 0, 1), says(2, 0, 1), says(3, 0, 1)];
    for list in 0..10 {
        let good = matches!(list, 1 | 3 | 5);
        let got = majority(&answers, list);
        assert_eq!(got == Err(BadList), !good, "{list}");
        assert_eq!(majority(&[], list), if good { Ok(None) } else { got });
    }
    assert!(majority(&answers, usize::MAX).is_err());
}

/// More than half of the list, not of those that answered.
#[test]
fn silence_gains_a_liar_nothing() {
    let (honest, liar) = (|i| says(i, 0, 10), |i| says(i, 500, 510));
    // One of one is all there is.
    assert_eq!(agree(1, &[liar(0)]), Some((500, 510)));
    assert_eq!(agree(3, &[liar(0)]), None);
    assert_eq!(agree(3, &[liar(0), honest(1)]), None);
    assert_eq!(agree(3, &[liar(0), honest(1), honest(2)]), Some((0, 10)));
    assert_eq!(agree(5, &[liar(0), liar(1)]), None);
    assert_eq!(agree(5, &[liar(0), liar(1), honest(2), honest(3)]), None);
    let all = [liar(0), liar(1), honest(2), honest(3), honest(4)];
    assert_eq!(agree(5, &all), Some((0, 10)));
    // The caller can say who was outvoted.
    let agreed = majority(&all, 5).unwrap().unwrap();
    let out: Vec<_> = all.iter().filter(|a| !agreed.meets(a, 0)).collect();
    assert_eq!(out, [&liar(0), &liar(1)]);
}

/// A source has one vote, however often it answers, and one that isn't on the
/// list has none, nor a say in which moment is spoken of.
#[test]
fn each_source_of_the_list_counts_once() {
    let twice = [says(0, 0, 10), says(0, 0, 10), says(0, 5, 10)];
    assert_eq!(agree(3, &twice), None);
    let mut more = twice.to_vec();
    more.push(says(2, 8, 20));
    assert_eq!(agree(3, &more), Some((8, 10)));
    let strangers = [says(0, 0, 10), says(3, 0, 10), says(usize::MAX, 0, 10)];
    assert_eq!(agree(3, &strangers), None);
    assert_eq!(agree(1, &[says(1, 0, 10)]), None);
    let old = Answer {
        at: 0,
        ..says(1, 0, 10)
    };
    let want = Agreed {
        earliest: 3,
        latest: 4,
        at: 5,
    };
    assert_eq!(majority(&[old, says(0, 3, 4)], 1), Ok(Some(want)));
}

/// All answers are moved to the oldest one's moment, and widened by the drift
/// since.
#[test]
fn answers_of_different_moments() {
    let later = |server, seconds: u64| Answer {
        server,
        earliest: i128::from(seconds * S),
        latest: i128::from(seconds * S + 10),
        at: 7 + seconds * S,
    };
    let drift = |seconds: u64| i128::from(seconds * S * PPM / 1_000_000);
    let at = |answers: &[Answer]| majority(answers, 3).unwrap();
    let got = at(&[later(1, 200), later(0, 100)]).unwrap();
    assert_eq!((got.at, got.earliest), (7 + 100 * S, i128::from(100 * S)));
    assert_eq!(
        (got.middle(), got.uncertainty()),
        (i128::from(100 * S) + 5, 5)
    );
    // The one of 200 s later is wider by 20 ms on each side.
    for (off, want) in [(10 + drift(200), true), (11 + drift(200), false)] {
        for sign in [1, -1] {
            let mut second = later(1, 200);
            second.earliest += sign * off;
            second.latest += sign * off;
            assert_eq!(at(&[later(0, 0), second]).is_some(), want, "{off}");
        }
    }
}

/// The margin and the rule are the caller's.
#[test]
fn a_rule_and_a_margin_of_ones_own() {
    let answers = [says(0, 0, 10), says(7, 16, 20)];
    let both = |margin| shared(answers.iter().copied(), margin, |who| who.count() == 2);
    assert_eq!(both(2), None);
    let got = both(3).unwrap();
    assert_eq!((got.earliest, got.latest), (13, 13));
    assert!(got.meets(&answers[1], 3) && !got.meets(&answers[1], 2));
    let got = shared(answers.iter().copied(), 0, |mut who| who.any(|w| w == 7));
    assert_eq!(got.map(|a| (a.earliest, a.latest)), Some((16, 20)));
    assert_eq!(shared([].into_iter(), 0, |_| true), None);
}
