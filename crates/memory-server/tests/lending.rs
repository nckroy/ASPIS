// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The lending rule: single cases, then seeded runs in which each job, and
//! one that registers only then, must find its 64 pages at every step.

mod common;

use aspis_memory::lending::*;
use aspis_memory::settings::*;
use common::{Rng, runs};

const NO_LIMIT: u64 = u64::MAX;

fn settings() -> Settings {
    Settings::new(DEFAULTS).unwrap()
}

/// The pool with this much free.
fn pool<'a>(free: u64, borrowed: &'a Borrowed, settings: &'a Settings) -> Pool<'a> {
    Pool {
        free,
        borrowed,
        settings,
    }
}

/// What stays free for 31 other jobs that borrowed nothing.
const OTHERS: u64 = 1_024 + 31 * 64;

#[test]
fn rows_without_a_job_count_for_their_whole_floor() {
    let s = settings();
    let nobody = Borrowed::default();
    assert_eq!(nobody.kept(0), OTHERS);
    let p = pool(OTHERS + 64, &nobody, &s);
    assert_eq!(p.for_fault(0, 64, NO_LIMIT), Ok(64));
    assert_eq!(p.for_fault(0, 65, NO_LIMIT), Err(Refusal::Short));
}

/// A greedy job takes all it can by faults. Then one that registers finds
/// its floor.
#[test]
fn a_late_registration_finds_its_floor() {
    let s = settings();
    let mut b = Borrowed::default();
    let (mut free, mut greedy) = (100_000, 0);
    while let Ok(n) = pool(free, &b, &s).for_fault(0, 1, NO_LIMIT) {
        assert!(n >= 1);
        (free, greedy) = (free - n, greedy + n);
        b.set(0, greedy, 0);
    }
    assert_eq!(free, OTHERS);
    let mut late = 0;
    while late < 64 {
        let n = pool(free, &b, &s).for_runtime(7, 1, NO_LIMIT).unwrap();
        assert!(n >= 1);
        (free, late) = (free - n, late + n);
        b.set(7, late, 0);
    }
    assert_eq!(late, 64);
    let p = pool(free, &b, &s);
    assert_eq!(p.for_fault(7, 1, NO_LIMIT), Err(Refusal::Short));
    // And still each of the 30 others.
    assert_eq!(p.for_fault(31, 64, NO_LIMIT), Ok(64));
}

/// 256 KiB is 64 pages. If they counted as pages, the job's floor would seem
/// used up, and others could take it. But a returned piece adds nothing to
/// the free pages.
#[test]
fn a_job_that_returned_a_piece_still_has_its_floor() {
    let s = settings();
    let mut b = Borrowed::default();
    b.set(3, 64, 64);
    assert_eq!(b.of(3), 0);
    let mut free = 50_000;
    let mut greedy = 0;
    while let Ok(n) = pool(free, &b, &s).for_fault(0, 1, NO_LIMIT) {
        assert!(n >= 1);
        (free, greedy) = (free - n, greedy + n);
        b.set(0, greedy, 0);
    }
    // The piece goes back. No page came free.
    b.set(3, 0, 0);
    assert_eq!(pool(free, &b, &s).for_fault(3, 64, NO_LIMIT), Ok(64));
}

/// The ninth piece may take a page of the store for its record.
#[test]
fn a_piece_past_the_eighth_needs_one_page() {
    let s = settings();
    let b = Borrowed::default();
    let at = |free| pool(free, &b, &s);
    assert_eq!(at(OTHERS).for_piece(0, 64, 7, NO_LIMIT), Ok(()));
    let ninth = |free| at(free).for_piece(0, 64, 8, NO_LIMIT);
    assert_eq!(ninth(OTHERS), Err(Refusal::Short));
    assert_eq!(ninth(OTHERS + 1), Ok(()));
    assert_eq!(at(0).for_piece(0, 64, 0, NO_LIMIT), Ok(()));
    // Its own limit comes first.
    assert_eq!(at(0).for_piece(0, 64, 8, 63), Err(Refusal::AtLimit));
    assert_eq!(at(OTHERS + 1).for_piece(0, 64, 8, 64), Ok(()));
}

#[test]
fn a_whole_batch_while_pages_are_plenty() {
    let s = settings();
    let b = Borrowed::default();
    let fault = |free, asked| pool(free, &b, &s).for_fault(0, asked, NO_LIMIT);
    assert_eq!(fault(4_097, 1), Ok(64));
    assert_eq!(fault(4_097, 100), Ok(100));
    // Not much less at the low watermark, where 1,088 are left for it.
    assert_eq!(fault(4_096, 1), Ok(64));
    assert_eq!(fault(OTHERS + 80, 1), Ok(40));
    assert_eq!(fault(OTHERS + 80, 41), Ok(41));
    assert_eq!(fault(OTHERS + 3, 1), Ok(1));
    // Not past the job's limit.
    let p = pool(10_000, &b, &s);
    assert_eq!(p.for_fault(0, 1, 10), Ok(10));
    assert_eq!(p.for_runtime(0, 1, 10), Ok(10));
    assert_eq!(p.for_fault(0, 11, 10), Err(Refusal::AtLimit));
    assert_eq!(p.for_runtime(0, 11, 10), Err(Refusal::AtLimit));
    assert_eq!(p.for_runtime(0, 0, 0), Ok(0));
}

/// A job that touches one page after the other gets all it may have below the
/// low watermark with few requests: each is a wait. The most is the default
/// batch, and near the end each request takes half.
#[test]
fn the_last_pages_take_few_requests() {
    let s = settings();
    let mut b = Borrowed::default();
    let (mut free, mut has, mut requests) = (4_096, 0, 0);
    while let Ok(n) = pool(free, &b, &s).for_fault(0, 1, NO_LIMIT) {
        assert!(n >= 1);
        (free, has, requests) = (free - n, has + n, requests + 1);
        b.set(0, has, 0);
    }
    assert_eq!((free, has), (OTHERS, 4_096 - OTHERS));
    assert!(requests <= 30, "{requests} requests for {has} pages");
}

/// Past its floor, a runtime stops at the low watermark, where a fault goes
/// on.
#[test]
fn a_runtime_leaves_the_rest_to_faults() {
    let s = settings();
    let mut b = Borrowed::default();
    // Room for one page above the low watermark: no batch.
    assert_eq!(pool(4_097, &b, &s).for_runtime(0, 1, NO_LIMIT), Ok(1));
    b.set(0, 60, 0);
    let runtime = |free, asked| pool(free, &b, &s).for_runtime(0, asked, NO_LIMIT);
    assert_eq!(runtime(4_096, 4), Ok(4));
    assert_eq!(runtime(4_096, 5), Err(Refusal::Short));
    assert_eq!(runtime(OTHERS + 4, 4), Ok(4));
    assert_eq!(runtime(OTHERS + 3, 4), Err(Refusal::Short));
    let fault = pool(4_096, &b, &s).for_fault(0, 5, NO_LIMIT);
    assert_eq!(fault, Ok(64));
    assert_eq!(runtime(5_000, 900), Ok(900));
    assert_eq!(runtime(5_000, 905), Err(Refusal::Short));
}

#[test]
fn numbers_out_of_range_do_no_harm() {
    let s = settings();
    let mut b = Borrowed::default();
    b.set(32, 5, 0);
    b.clear(usize::MAX);
    assert_eq!(b, Borrowed::default());
    assert_eq!(b.of(32), 0);
    b.set(0, 1, 2);
    assert_eq!(b.of(0), 0);
    b.set(0, u64::MAX, 0);
    let p = pool(u64::MAX, &b, &s);
    assert_eq!(p.for_fault(0, u64::MAX, NO_LIMIT), Err(Refusal::Short));
    assert!(pool(0, &b, &s).for_fault(0, 1, NO_LIMIT).is_err());
}

/// Random jobs borrow, return pages and pieces, and end. After each step,
/// every row can have its floor, all of them together, and 1,024 pages are
/// left. The rule itself isn't asked: only sums of the model are.
#[test]
fn every_floor_is_there_at_every_step() {
    let s = settings();
    for seed in 0..runs(2_000) {
        let mut rng = Rng::new(seed);
        let mut free = 3_072 + rng.below(30_000);
        let mut pages = [0u64; ROWS];
        let mut pieces = [0u64; ROWS];
        let mut lent = 0;
        for step in 0..500 {
            let row = rng.below(ROWS as u64) as usize;
            let mut b = Borrowed::default();
            for r in 0..ROWS {
                b.set(r, pages[r] + pieces[r], pieces[r]);
            }
            let asked = 1 + if rng.percent(80) {
                rng.below(40)
            } else {
                rng.below(3_000)
            };
            let room = if rng.percent(70) {
                NO_LIMIT
            } else {
                rng.below(200)
            };
            let p = pool(free, &b, &s);
            let got = match rng.below(10) {
                0..4 => p.for_fault(row, asked, room),
                4..7 => p.for_runtime(row, asked, room),
                7 => {
                    let held = rng.below(12) as usize;
                    let ok = p.for_piece(row, asked, held, room).is_ok();
                    if ok {
                        pieces[row] += asked;
                    }
                    // The kernel takes the page only sometimes.
                    Ok(u64::from(ok && held >= INLINE_RECORDS && rng.percent(50)))
                }
                8 => {
                    let back = rng.below(pages[row] + 1);
                    (pages[row], free) = (pages[row] - back, free + back);
                    pieces[row] = 0;
                    Ok(0)
                }
                _ => {
                    free += pages[row];
                    (pages[row], pieces[row]) = (0, 0);
                    Ok(0)
                }
            };
            if let Ok(n) = got {
                assert!(n <= free, "seed {seed}, step {step}");
                (pages[row], free) = (pages[row] + n, free - n);
                lent += n;
            }
            let floors: u64 = pages.iter().map(|&b| 64u64.saturating_sub(b)).sum();
            assert!(
                free >= 1_024 + floors,
                "seed {seed}, step {step}: {free} free, {floors} to come"
            );
        }
        assert!(lent > 0, "seed {seed}: nothing was lent");
    }
}
