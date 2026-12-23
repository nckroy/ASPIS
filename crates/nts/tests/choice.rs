// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What servers agree on: cases, and 2,000 seeds against a search through
//! every time, `KSCHED_RUNS_SCALE` times as many nightly.

#[path = "../../time/tests/common/mod.rs"]
mod time;

use aspis_nts::choice::{Agreed, Answer, MARGIN, WIDEST, choose, without_roots};
use aspis_nts::ntp::MAX_DISTANCE;
use aspis_nts::round::{MAX_TRIP, ROUND};
use aspis_public_cert::roots;
use aspis_public_cert::servers::Server;
use time::{MS, Rng, S, runs};

fn servers(from: &[usize]) -> Vec<Server<'static>> {
    let server = |i: &usize| Server {
        name: "a.test",
        operator: "a test",
        root: roots::ALL[*i],
    };
    from.iter().map(server).collect()
}

/// An answer in milliseconds, all of the same moment.
fn says(server: usize, earliest: i128, latest: i128) -> Answer {
    Answer {
        server,
        earliest: earliest * i128::from(MS),
        latest: latest * i128::from(MS),
        at: 5,
    }
}

/// What they agree on in milliseconds, without the margin.
fn agree(roots: &[usize], answers: &[Answer]) -> Option<(i128, i128)> {
    let ms = i128::from(MS);
    choose(answers, &servers(roots)).map(|a| (a.earliest / ms + 50, a.latest / ms - 50))
}

const FIVE: [usize; 5] = [0, 0, 1, 2, 2];

#[test]
fn three_under_two_roots() {
    let [a, b, c] = [says(0, 0, 100), says(1, 50, 200), says(2, 20, 90)];
    assert_eq!(agree(&FIVE, &[a, b, c]), Some((50, 90)));
    assert_eq!(agree(&FIVE, &[c, a, b]), Some((50, 90)));
    // Two aren't enough, nor three under one root.
    assert_eq!(agree(&FIVE, &[a, b]), None);
    assert_eq!(agree(&FIVE, &[]), None);
    assert_eq!(agree(&[0, 0, 0, 1, 2], &[a, b, c]), None);
    assert!(without_roots(&[a, b, c], &servers(&[0, 0, 0, 1, 2])));
    assert!(!without_roots(&[a, b], &servers(&FIVE)));
    // A server that isn't on the list doesn't count.
    assert_eq!(agree(&FIVE, &[a, b, says(5, 20, 90)]), None);
}

#[test]
fn liars() {
    let honest = [says(0, 0, 100), says(2, 10, 110), says(4, 20, 120)];
    // Two that agree with each other, and not with the honest ones.
    let mut answers = honest.to_vec();
    answers.extend([says(1, 90_000, 90_010), says(3, 90_000, 90_010)]);
    assert_eq!(agree(&FIVE, &answers), Some((20, 100)));
    // Without one of the honest there is nothing, however many answered.
    answers.remove(0);
    assert_eq!(agree(&FIVE, &answers), None);
    assert!(!without_roots(&answers, &servers(&FIVE)));
    // Three liars win. More than two aren't believed to lie.
    answers.push(says(0, 90_005, 90_006));
    assert_eq!(agree(&FIVE, &answers), Some((90_005, 90_006)));
}

#[test]
fn two_groups_that_agree() {
    // The third is in both. The result covers both, and the third covers it.
    let answers = [
        says(0, 0, 10),
        says(1, 0, 20),
        says(2, 0, 900),
        says(3, 500, 910),
        says(4, 800, 1_000),
    ];
    assert_eq!(agree(&FIVE, &answers), Some((0, 900)));
}

#[test]
fn answers_of_different_moments() {
    let later = |server, seconds: u64| Answer {
        server,
        earliest: i128::from(seconds * S),
        latest: i128::from(seconds * S + 10),
        at: 7 + seconds * S,
    };
    // The count drifts by 100 µs in a second.
    let answers = [later(0, 100), later(1, 0), later(2, 200)];
    let agreed = choose(&answers, &servers(&FIVE)).unwrap();
    assert_eq!(agreed.at, 7);
    let margin = i128::from(MARGIN);
    assert_eq!((agreed.earliest, agreed.latest), (-margin, 10 + margin));
    assert_eq!((agreed.middle(), agreed.uncertainty()), (5, MARGIN + 5));
    // The one of 200 s later is wider by 20 ms on each side.
    let edge = |off: i128| {
        let mut answers = answers;
        answers[2].earliest += off;
        answers[2].latest += off;
        choose(&answers, &servers(&FIVE))
    };
    let most = 10 + 2 * margin + 20 * i128::from(MS);
    assert!(edge(most).is_some());
    assert_eq!(edge(most + 1), None);
}

#[test]
fn half_of_an_odd_width() {
    let agreed = Agreed {
        earliest: -4,
        latest: 3,
        at: 0,
    };
    assert_eq!((agreed.middle(), agreed.uncertainty()), (-1, 4));
}

/// The widest that answers can be, from the ends of a round. It is less than
/// what the time service takes.
#[test]
fn the_widest() {
    let half = i128::from(MAX_DISTANCE);
    let wide = |server, at: u64| Answer {
        server,
        earliest: i128::from(at) - half,
        latest: i128::from(at + MAX_TRIP) + half,
        at,
    };
    let answers = [wide(0, 1), wide(1, ROUND), wide(2, ROUND + 1)];
    let agreed = choose(&answers, &servers(&FIVE)).unwrap();
    assert!(agreed.uncertainty() <= WIDEST.div_ceil(2));
    assert_eq!(WIDEST, 1_648 * MS);
}

#[test]
fn it_is_what_a_search_finds() {
    let (mut some, mut wide) = (0, 0);
    for seed in 0..runs(2_000) {
        let mut rng = Rng::seeded(seed);
        let roots: Vec<_> = (0..5).map(|_| rng.below(3) as usize).collect();
        let answers: Vec<_> = (0..1 + rng.below(5) as usize)
            .map(|server| {
                let from = i128::from(rng.below(20));
                says(server, from * 100, (from + i128::from(rng.below(8))) * 100)
            })
            .collect();
        // Every end is a multiple of 50 ms, with the margin.
        let good = |time: &i128| {
            let who = answers.iter().filter(|a| {
                let ms = i128::from(MS);
                (a.earliest / ms - 50..=a.latest / ms + 50).contains(time)
            });
            let who: Vec<_> = who.map(|a| roots[a.server]).collect();
            who.len() >= 3 && who.iter().any(|r| *r != who[0])
        };
        let times: Vec<_> = (-2..60).map(|t| t * 50).filter(good).collect();
        let want = times.first().map(|t| (t + 50, times[times.len() - 1] - 50));
        assert_eq!(agree(&roots, &answers), want, "seed {seed}: {answers:?}");
        some += u32::from(want.is_some());
        wide += u32::from(want.is_some_and(|_| times.windows(2).any(|w| w[1] - w[0] > 50)));
    }
    println!("{some} agree, {wide} of them in two groups");
    assert!(some >= 200 && wide >= 5, "{some}, {wide}");
}
