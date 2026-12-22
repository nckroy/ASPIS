// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Each health test at its cutoff, and one below; the start-up test; and a
//! stream that starts over.

mod common;

use aspis_entropy::{
    health::{Health, Verdict},
    limits::{Cutoffs, FIRST_WORDS, HARDWARE, JITTER, LOOK_BACK, START_UP, WINDOW},
};
use common::Rng;

fn health(cutoffs: Cutoffs) -> Health {
    Health::new(cutoffs, cutoffs == HARDWARE)
}

/// So many equal octets in a row are an alarm, and one fewer isn't, wherever
/// they are in a submission, and whether one holds them all.
#[test]
fn the_repetition_count() {
    for cutoffs in [HARDWARE, JITTER] {
        let c = cutoffs.repetition as usize;
        for before in [0, 1, 7, 64] {
            for (n, want) in [(c - 1, Verdict::Fine), (c, Verdict::Alarm)] {
                let mut rng = Rng::new(3);
                let mut samples = rng.octets(before);
                if samples.last() == Some(&0x5a) {
                    samples.pop();
                }
                samples.extend(vec![0x5a; n]);
                samples.push(0x5b);
                // Without the test of words, which would find equal ones too.
                let mut whole = Health::new(cutoffs, false);
                assert_eq!(whole.test(&samples), want, "{n} after {before}");
                let mut split = Health::new(cutoffs, false);
                let last = samples.iter().map(|x| split.test(&[*x]));
                let alarms = last.filter(|&v| v == Verdict::Alarm).count();
                assert_eq!(alarms, usize::from(want == Verdict::Alarm));
            }
        }
    }
}

/// A window in which `equal` octets are its first, never many in a row.
fn window(equal: usize) -> Vec<u8> {
    let others = WINDOW as usize - equal;
    let mut out = Vec::new();
    let (mut a, mut b) = (equal, others);
    let row = equal / others.max(1) + 1;
    while a + b > 0 {
        let ones = row.min(a);
        out.extend(std::iter::repeat_n(1, ones));
        a -= ones;
        if b > 0 {
            // Not one value either.
            out.push(2 + (b % 100) as u8);
            b -= 1;
        }
    }
    out
}

/// So many octets like a window's first are an alarm, and one fewer isn't.
#[test]
fn the_adaptive_proportion() {
    for cutoffs in [HARDWARE, JITTER] {
        let c = cutoffs.proportion as usize;
        for (equal, want) in [(c - 1, Verdict::Fine), (c, Verdict::Alarm)] {
            let samples = window(equal);
            assert_eq!(samples.len(), WINDOW as usize);
            assert_eq!(Health::new(cutoffs, false).test(&samples), want, "{equal}");
            // The next window counts anew: two that are just right are fine.
            let mut h = Health::new(cutoffs, false);
            let pair = [window(c - 1), window(c - 1)].concat();
            assert_eq!(h.test(&pair), Verdict::Fine);
            // A window may span submissions.
            let mut h = Health::new(cutoffs, false);
            let mut last = Verdict::Fine;
            for part in samples.chunks(100) {
                if h.test(part) == Verdict::Alarm {
                    last = Verdict::Alarm;
                }
            }
            assert_eq!(last, want);
        }
    }
}

/// A word that came among the last 128 is an alarm, and one from before
/// them isn't: the source has gone on, and only a full history would tell.
#[test]
fn a_repeated_word() {
    for (between, want) in [
        (0, Verdict::Alarm),
        (LOOK_BACK - 1, Verdict::Alarm),
        (LOOK_BACK, Verdict::Fine),
    ] {
        let mut rng = Rng::new(9);
        let word = rng.octets(8);
        let mut h = health(HARDWARE);
        // Its start-up test is over, and its first words are others.
        assert_eq!(h.test(&rng.octets(START_UP as usize)), Verdict::Fine);
        assert_eq!(h.test(&word), Verdict::Fine);
        assert_eq!(h.test(&rng.octets(8 * between)), Verdict::Fine);
        assert_eq!(h.test(&word), want, "{between} words between");
    }
}

/// A buffer that is handed in twice is found, whatever its length. Jitter's
/// words hold too little to be compared.
#[test]
fn a_buffer_handed_in_twice() {
    for length in [8, 9, 60, 64, 511, 512] {
        let samples = Rng::new(length).octets(length as usize);
        let mut h = health(HARDWARE);
        assert_eq!(h.test(&samples), Verdict::Fine);
        assert_eq!(h.test(&samples), Verdict::Alarm, "{length}");
        let mut h = health(JITTER);
        assert_eq!(h.test(&samples), Verdict::Fine);
        assert_eq!(h.test(&samples), Verdict::Fine);
    }
    // Shorter ones are joined, so it takes until a word repeats: at most
    // eight for the words to begin at the same place again, and eight more.
    for length in 1..8 {
        let samples: Vec<u8> = (0..length).collect();
        let mut h = health(HARDWARE);
        let alarm = (0..17).position(|_| h.test(&samples) == Verdict::Alarm);
        assert!(alarm.is_some(), "{length}");
    }
}

/// The start-up test takes 1,024 octets, and a restart takes them again.
#[test]
fn the_start_up_test() {
    let mut rng = Rng::new(1);
    let mut h = health(HARDWARE);
    for _ in 0..2 {
        assert!(h.starting());
        for _ in 0..START_UP {
            assert!(h.starting());
            assert_eq!(h.test(&rng.octets(1)), Verdict::Fine);
        }
        assert!(!h.starting());
        h.restart();
    }
}

/// In a later start-up test, one of the first 16 words of the boot is the
/// source's stream from its beginning. The 17th isn't kept, and after the
/// test nothing is compared with them.
#[test]
fn a_stream_that_starts_over() {
    let octets = |n: usize| Rng::new(5).octets(8 * n);
    let given = 4 * START_UP as usize / 8;
    let mut h = health(HARDWARE);
    assert_eq!(h.test(&octets(given)), Verdict::Fine);
    let word = |i: usize| octets(given)[8 * i..][..8].to_vec();
    // Healthy: an old word is only an old word.
    assert_eq!(h.test(&word(0)), Verdict::Fine);
    for i in [0, FIRST_WORDS - 1] {
        h.restart();
        assert_eq!(h.test(&word(i)), Verdict::StartsOver, "{i}");
    }
    h.restart();
    assert_eq!(h.test(&word(FIRST_WORDS)), Verdict::Fine);
    // Jitter's aren't kept.
    let mut h = health(JITTER);
    assert_eq!(h.test(&octets(given)), Verdict::Fine);
    h.restart();
    assert_eq!(h.test(&word(0)), Verdict::Fine);
}

/// An honest device raises none of the alarms in 16 MiB, and one whose
/// octets are only ever one of two values, at 1 bit each, neither: that is
/// what the cutoffs are for. Its words do repeat, by chance, so they are left
/// out.
#[test]
fn honest_devices_pass() {
    let mut rng = Rng::new(11);
    let mut h = health(HARDWARE);
    for _ in 0..(16 << 20) / 512 {
        assert_eq!(h.test(&rng.octets(512)), Verdict::Fine);
    }
    let mut h = Health::new(HARDWARE, false);
    for _ in 0..(4 << 20) / 512 {
        let bits: Vec<u8> = rng.octets(512).iter().map(|x| x >> 7).collect();
        assert_eq!(h.test(&bits), Verdict::Fine);
    }
}
