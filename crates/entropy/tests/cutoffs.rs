// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The health tests' cutoffs, computed from the formulas of NIST SP 800-90B
//! (January 2018), sections 4.4.1 and 4.4.2.

use aspis_entropy::limits::{Cutoffs, HARDWARE, JITTER, WINDOW};

/// The repetition count test's: 1 + ⌈-log2(α) / H⌉.
fn repetition(entropy: f64, alpha_log2: f64) -> u32 {
    1 + (-alpha_log2 / entropy).ceil() as u32
}

/// The adaptive proportion test's: 1 + CRITBINOM(W, 2^-H, 1 - α), which is
/// the least k that at most k of W samples equal the first with a
/// probability of 1 - α. Written with the upper tail, whose terms are small:
/// a sum near 1 would lose 2^-40 in its rounding.
fn proportion(entropy: f64, alpha_log2: f64) -> u32 {
    let (w, p) = (f64::from(WINDOW), (-entropy).exp2());
    // The logarithm of the term for k = W, which may be too small for a
    // number, and then of each one below it from the one above.
    let mut term = -entropy * w;
    let mut tail = 0.0;
    for n in (0..=WINDOW).rev() {
        tail += term.exp2();
        if tail > alpha_log2.exp2() {
            return 1 + n;
        }
        let k = f64::from(n);
        term += (k / (w - k + 1.0) * (1.0 - p) / p).log2();
    }
    panic!("the terms add up to 1");
}

fn cutoffs(entropy: f64, alpha_log2: f64) -> Cutoffs {
    Cutoffs {
        repetition: repetition(entropy, alpha_log2),
        proportion: proportion(entropy, alpha_log2),
    }
}

/// The document's own examples, at α = 2^-20: section 4.4.1's text, and Table
/// 2's column for sources with more than two values.
#[test]
fn the_formulas_give_the_documents_examples() {
    assert_eq!(repetition(2.0, -20.0), 11);
    // "Approximately once per 10^12 samples" is about 2^-40.
    assert_eq!(repetition(8.0, -40.0), 6);
    for (entropy, cutoff) in [(0.5, 410), (1.0, 311), (2.0, 177), (4.0, 62)] {
        assert_eq!(proportion(entropy, -20.0), cutoff, "{entropy}");
    }
}

/// The service's, at α = 2^-40.
#[test]
fn the_services_cutoffs_follow_from_the_formulas() {
    assert_eq!(cutoffs(1.0, -40.0), HARDWARE);
    assert_eq!(cutoffs(0.25, -40.0), JITTER);
}
