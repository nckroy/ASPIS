// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The allocator's single cases. `simulation.rs` holds it to a model.

use aspis_memory::pieces::*;
use aspis_memory::rows::Fixed;

const MIB_64: u64 = 1 << 26;

/// Originals of these sizes, one after another, and whether each is used.
fn pool(originals: &[(u8, bool)]) -> Pieces {
    let mut p = Pieces::new();
    for (i, &(bits, used)) in originals.iter().enumerate() {
        assert!(p.add(i, (i as u64 + 1) * MIB_64, bits, used));
    }
    p
}

fn clean(n: usize) -> Pieces {
    pool(&vec![(26, false); n])
}

/// The address of a new piece.
fn take(p: &mut Pieces, row: usize, number: u32, bits: u8) -> Result<u64, NoPiece> {
    p.take(row, number, bits, false).map(|g| {
        assert_eq!(p.piece(row, number), Some((g.base, g.bits)));
        g.base
    })
}

/// Lets W do all there is, and says what it did.
fn work(p: &mut Pieces) -> Vec<Task> {
    let mut did = Vec::new();
    while let Some(t) = p.next_task(None) {
        did.push(t);
        assert_eq!(p.done(Ended::Done), None);
        assert!(did.len() < 1_000, "W never ends");
    }
    did
}

fn give_back(p: &mut Pieces, row: usize, number: u32) {
    p.release(row, number, true).unwrap();
    work(p);
    assert_eq!(p.piece(row, number), None);
}

#[test]
fn a_piece_is_carved_and_lent() {
    let mut p = clean(2);
    let g = p.take(0, 7, 14, false).unwrap();
    let [Some(Step::Out { original, to }), Some(carve), Some(lend)] = g.steps else {
        panic!("{g:?}");
    };
    assert_eq!(original.index(), 0);
    let piece = g.piece;
    let from = to;
    assert_eq!(
        carve,
        Step::Carve {
            from,
            bits: 14,
            to: piece
        }
    );
    assert_eq!(lend, Step::Lend { piece });
    assert_ne!(to, piece);
    assert_eq!((g.base, g.bits), (MIB_64, 14));

    // The next of the same region, on its own alignment.
    let g = p.take(1, 7, 16, false).unwrap();
    assert_eq!(g.steps[0], None);
    assert_eq!(g.base, MIB_64 + (1 << 16));
}

#[test]
fn sizes() {
    let mut p = clean(3);
    assert_eq!(p.take(0, 1, 27, false), Err(NoPiece::TooLarge));
    assert_eq!(p.take(0, 1, 255, false), Err(NoPiece::TooLarge));
    assert_eq!(p.take(0, 1, 0, false).unwrap().bits, 12);
    let g = p.take(0, 2, 26, false).unwrap();
    assert!(matches!(
        g.steps,
        [Some(Step::Out { .. }), None, Some(Step::Lend { .. })]
    ));
    assert_eq!(p.take(32, 1, 12, false), Err(NoPiece::Short));
}

#[test]
fn what_an_original_must_be() {
    let mut p = Pieces::new();
    assert!(!p.add(0, MIB_64, 27, false));
    assert!(!p.add(0, MIB_64, 11, false));
    assert!(!p.add(0, MIB_64 + 4096, 26, false));
    assert!(!p.add(256, MIB_64, 26, false));
    assert!(!p.add(0, 0u64.wrapping_sub(4096), 12, false));
    assert!(p.add(255, MIB_64, 26, false));
    assert!(!p.add(255, MIB_64, 26, false));
    assert_eq!(p.whole_originals(), 1);
}

// The search's order.

#[test]
fn a_free_piece_of_the_size_comes_first() {
    let mut p = clean(3);
    let a = take(&mut p, 0, 1, 14).unwrap();
    take(&mut p, 0, 2, 14).unwrap();
    give_back(&mut p, 0, 1);
    assert_eq!(take(&mut p, 1, 1, 14), Ok(a));
}

#[test]
fn the_region_with_the_least_room_comes_next() {
    let mut p = pool(&[(26, false), (26, false), (26, false), (26, false)]);
    let half = take(&mut p, 0, 1, 25).unwrap();
    let most = take(&mut p, 0, 2, 25).unwrap();
    assert_eq!(most, half + (1 << 25));
    // Another original, of which half is left.
    let other = take(&mut p, 0, 3, 25).unwrap();
    assert_ne!(other & !(MIB_64 - 1), half);
    work(&mut p);
    // A third isn't needed.
    let small = take(&mut p, 0, 4, 12).unwrap();
    assert_eq!(small, other + (1 << 25));
    // 24 bits fit there still, and 25 don't.
    assert_eq!(take(&mut p, 0, 5, 24), Ok(other + (1 << 25) + (1 << 24)));
    let third = take(&mut p, 0, 6, 25).unwrap();
    assert_eq!(third & (MIB_64 - 1), 0);
}

/// A larger piece that came back is used memory, so W clears it before S
/// carves it.
#[test]
fn the_smallest_larger_free_piece_comes_third() {
    let mut p = clean(3);
    take(&mut p, 0, 1, 25).unwrap();
    let b = take(&mut p, 0, 2, 24).unwrap();
    let c = take(&mut p, 0, 3, 24).unwrap();
    work(&mut p);
    give_back(&mut p, 0, 3);
    assert_eq!(take(&mut p, 0, 4, 13), Err(NoPiece::Soon { resets: 24 }));
    let did = work(&mut p);
    assert!(
        matches!(did[..], [Task::Merge { reset: true, .. }]),
        "{did:?}"
    );
    assert_eq!(take(&mut p, 0, 4, 13), Ok(c));
    assert_eq!(take(&mut p, 0, 5, 13), Ok(c + (1 << 13)));

    // The region is all free again. It serves as a piece of its own size,
    // once W has merged it, and nothing is cleared.
    give_back(&mut p, 0, 4);
    give_back(&mut p, 0, 5);
    assert_eq!(take(&mut p, 0, 6, 24), Err(NoPiece::Soon { resets: 0 }));
    let did = work(&mut p);
    assert!(
        matches!(did[..], [Task::Merge { reset: false, .. }]),
        "{did:?}"
    );
    assert_eq!(take(&mut p, 0, 6, 24), Ok(c));
    assert_eq!(p.piece(0, 2), Some((b, 24)));
}

/// A small original is opened before a large one.
#[test]
fn another_original_is_the_smallest_that_fits() {
    let mut p = pool(&[(26, false), (22, false), (20, false), (26, false)]);
    let base = |i: u64| (i + 1) * MIB_64;
    assert_eq!(take(&mut p, 0, 1, 12), Ok(base(2)));
    assert_eq!(take(&mut p, 0, 2, 21), Ok(base(1)));
    assert_eq!(take(&mut p, 0, 3, 23), Ok(base(0)));
    // The last one is the store's.
    assert_eq!(take(&mut p, 0, 4, 26), Err(NoPiece::Short));
}

// The last original.

#[test]
fn the_last_whole_original_is_the_stores() {
    let mut p = clean(1);
    assert_eq!(take(&mut p, 0, 1, 12), Err(NoPiece::Short));
    assert_eq!(p.whole_originals(), 1);
    assert!(matches!(p.for_store(1, true), Supply::Now(_)));

    // One that is smaller doesn't do instead.
    let mut p = pool(&[(26, false), (20, false)]);
    assert_eq!(take(&mut p, 0, 1, 25), Err(NoPiece::Short));
    assert!(take(&mut p, 0, 1, 12).is_ok());
    assert_eq!(p.whole_originals(), 1);
}

/// All of an original that is out came back, while the store took the
/// others. Then it is the last whole one, and jobs get nothing more of it.
#[test]
fn an_original_that_came_back_can_be_the_last() {
    let mut p = clean(2);
    take(&mut p, 0, 1, 12).unwrap();
    let Supply::Now(o) = p.for_store(1, true) else {
        panic!();
    };
    p.given(o, true);
    // While someone has a piece of it, others may.
    assert!(take(&mut p, 0, 2, 12).is_ok());
    p.job_ended(0);
    assert_eq!(p.whole_originals(), 1);
    assert_eq!(take(&mut p, 0, 1, 12), Err(NoPiece::Short));
    // It is out and used, so W gives it.
    assert_eq!(p.for_store(1, true), Supply::Coming);
    let t = p.next_task(None).unwrap();
    assert!(matches!(t, Task::Give { out: Some(_), .. }), "{t:?}");
    assert_eq!(p.for_store(1, true), Supply::Coming);
    p.done(Ended::Done);
    assert_eq!(p.for_store(1, true), Supply::None);
    assert_eq!(p.whole_originals(), 0);
}

/// The same while W is about some of it: nobody has anything of it, so it
/// isn't shared.
#[test]
fn an_original_that_the_helper_is_about_can_be_the_last() {
    let mut p = clean(2);
    take(&mut p, 0, 1, 25).unwrap();
    take(&mut p, 0, 2, 24).unwrap();
    take(&mut p, 0, 3, 24).unwrap();
    give_back(&mut p, 0, 2);
    assert_eq!(take(&mut p, 0, 4, 12), Err(NoPiece::Soon { resets: 24 }));
    let t = p.next_task(None).unwrap();
    assert!(matches!(t, Task::Merge { .. }), "{t:?}");
    let Supply::Now(o) = p.for_store(1, true) else {
        panic!();
    };
    p.given(o, true);
    p.job_ended(0);
    assert_eq!(take(&mut p, 0, 1, 25), Err(NoPiece::Short));
    p.done(Ended::Done);
    assert_eq!(p.whole_originals(), 1);
    assert_eq!(take(&mut p, 0, 1, 25), Err(NoPiece::Short));
}

// The stock.

#[test]
fn a_used_original_is_cleaned_ahead_of_need() {
    let mut p = pool(&[(26, true), (26, true), (26, true)]);
    let did = work(&mut p);
    assert!(
        matches!(
            did[..],
            [Task::KeepOriginal {
                out: None,
                reset: true,
                ..
            }]
        ),
        "{did:?}"
    );
    // The clean one is opened at once, and the next is cleaned.
    assert_eq!(take(&mut p, 0, 1, 12), Ok(MIB_64));
    assert_eq!(work(&mut p).len(), 1);
    assert!(matches!(p.for_store(1, true), Supply::Now(_)));
}

/// A job that takes and releases one page makes W clear nothing.
#[test]
fn merging_is_lazy() {
    let mut p = clean(3);
    for round in 0..100 {
        take(&mut p, 0, round, 12).unwrap();
        p.release(0, round, true).unwrap();
        let did = work(&mut p);
        assert!(matches!(did[..], [Task::TakeBack { .. }]), "{did:?}");
    }
}

/// For all of an original, one that is used already goes first: the job
/// resets what it gets, and the clean one stays in stock.
#[test]
fn a_whole_original_is_lent_used() {
    let mut p = pool(&[(26, false), (26, true), (26, true)]);
    for round in 0..10 {
        assert_eq!(take(&mut p, 0, round, 26), Ok(2 * MIB_64));
        p.release(0, round, true).unwrap();
        let did = work(&mut p);
        assert!(matches!(did[..], [Task::TakeBack { .. }]), "{did:?}");
    }
}

// The same number again.

#[test]
fn the_same_number_again() {
    let mut p = clean(3);
    let a = take(&mut p, 0, 9, 14).unwrap();
    // Something is made from it, so it stays.
    assert_eq!(p.take(0, 9, 14, false), Err(NoPiece::InUse));
    assert_eq!(p.piece(0, 9), Some((a, 14)));
    // It is empty, so W takes it back first.
    assert_eq!(p.take(0, 9, 13, true), Err(NoPiece::Soon { resets: 0 }));
    assert_eq!(p.take(0, 9, 13, true), Err(NoPiece::Soon { resets: 0 }));
    assert_eq!(p.take(0, 9, 13, false), Err(NoPiece::Soon { resets: 0 }));
    let did = work(&mut p);
    assert!(
        matches!(did[..], [Task::TakeBack { row: 0, base, .. }] if base == a),
        "{did:?}"
    );
    // Then the number is free, and the size is what it asks now.
    let b = take(&mut p, 0, 9, 13).unwrap();
    assert_ne!(a, b);
    // Another job's number is its own.
    assert!(take(&mut p, 1, 9, 13).is_ok());
}

/// The job filled the piece between S's look and W's.
#[test]
fn a_piece_that_fills_meanwhile_stays() {
    let mut p = clean(2);
    let a = take(&mut p, 0, 1, 14).unwrap();
    assert_eq!(p.release(0, 1, true), Ok(()));
    p.next_task(None).unwrap();
    p.done(Ended::InUse);
    assert_eq!(p.piece(0, 1), Some((a, 14)));
    assert_eq!(p.release(0, 1, false), Err(NotReleased::InUse));
    assert_eq!(p.release(0, 2, true), Err(NotReleased::NoSuchPiece));
}

#[test]
fn reclaim_takes_a_piece_by_its_address() {
    let mut p = clean(2);
    let a = take(&mut p, 0, 1, 14).unwrap();
    assert!(!p.reclaim(1, a));
    assert!(!p.reclaim(0, a + 4096));
    assert!(p.reclaim(0, a));
    assert!(!p.reclaim(0, a));
    work(&mut p);
    assert_eq!(p.piece(0, 1), None);
}

// Ends and failures.

#[test]
fn a_job_ends_while_its_piece_is_taken_back() {
    for how in [Ended::Done, Ended::InUse, Ended::Failed] {
        let mut p = clean(2);
        let a = take(&mut p, 0, 1, 14).unwrap();
        take(&mut p, 0, 2, 14).unwrap();
        take(&mut p, 1, 1, 14).unwrap();
        p.release(0, 1, true).unwrap();
        p.next_task(None).unwrap();
        p.job_ended(0);
        // The next job in this row has other numbers, or the same.
        assert_eq!(p.piece(0, 1), None);
        assert_ne!(take(&mut p, 0, 1, 14), Ok(a));
        p.done(how);
        assert_eq!(take(&mut p, 0, 3, 14), Ok(a), "{how:?}");
    }
}

#[test]
fn a_lend_that_the_kernel_refused() {
    let mut p = clean(2);
    let a = take(&mut p, 0, 1, 14).unwrap();
    p.not_lent(0, 1, NotLent::Refused);
    assert_eq!(p.piece(0, 1), None);
    // The original is out, and whole.
    assert_eq!(p.whole_originals(), 2);
    assert_eq!(take(&mut p, 0, 2, 14), Ok(a));
    p.not_lent(5, 5, NotLent::Refused);
}

/// Only a bug makes a carve fail. The region is left as it is.
#[test]
fn a_piece_that_was_not_made() {
    let mut p = clean(3);
    take(&mut p, 0, 1, 14).unwrap();
    take(&mut p, 0, 2, 14).unwrap();
    p.not_lent(0, 2, NotLent::NotMade);
    let other = take(&mut p, 0, 3, 14).unwrap();
    assert_eq!(other, 2 * MIB_64);
    p.job_ended(0);
    work(&mut p);
    assert_eq!(p.whole_originals(), 2);

    let mut p = clean(3);
    take(&mut p, 0, 1, 26).unwrap();
    p.not_lent(0, 1, NotLent::NotMade);
    assert_eq!(p.whole_originals(), 2);
    assert_eq!(take(&mut p, 0, 1, 26), Ok(2 * MIB_64));
}

#[test]
fn what_fails_with_the_helper_is_left() {
    let mut p = pool(&[(26, true), (26, true)]);
    p.next_task(None).unwrap();
    p.done(Ended::Failed);
    assert_eq!(p.whole_originals(), 1);
    assert_eq!(p.for_store(1, true), Supply::Coming);
    assert!(matches!(
        p.next_task(None),
        Some(Task::Give { out: None, .. })
    ));
    p.done(Ended::Failed);
    assert_eq!(p.for_store(1, true), Supply::None);
    assert_eq!(p.next_task(None), None);
    assert_eq!(p.done(Ended::Done), None);
}

// Counts.

#[test]
fn a_job_has_32_pieces_at_most() {
    let mut p = clean(4);
    for n in 0..32 {
        take(&mut p, 0, n, 12).unwrap();
    }
    assert_eq!(take(&mut p, 0, 32, 12), Err(NoPiece::Most));
    assert!(take(&mut p, 1, 32, 12).is_ok());
    give_back(&mut p, 0, 0);
    assert!(take(&mut p, 0, 32, 12).is_ok());
}

/// However many greedy jobs there are, each other job gets four.
#[test]
fn four_pieces_are_kept_for_each_job() {
    let mut p = clean(4);
    let mut had = 0;
    for row in 0..28 {
        for n in 0..32 {
            had += usize::from(take(&mut p, row, n, 12).is_ok());
        }
    }
    // The last four rows have nothing yet.
    assert_eq!(had, PIECES - 4 * PIECES_KEPT);
    for row in 28..32 {
        for n in 0..4 {
            assert!(take(&mut p, row, n, 12).is_ok(), "{row}: {n}");
        }
        assert_eq!(take(&mut p, row, 4, 12), Err(NoPiece::Most));
    }
}

/// Two halves use up a region, so each two take another original. However
/// many regions greedy jobs keep open, each other job gets its four.
#[test]
fn four_regions_are_kept_for_each_job() {
    let mut p = clean(230);
    let shared = REGIONS - 24 * REGIONS_KEPT;
    // Eight jobs take all that there is but for the others' regions.
    for n in 0..2 * shared as u32 {
        let got = take(&mut p, n as usize / 24, n, 25);
        assert!(got.is_ok(), "{n}: {got:?}");
    }
    assert_eq!(take(&mut p, 0, 1_000, 25), Err(NoPiece::Most));
    // All of an original needs no region.
    assert!(take(&mut p, 0, 1_000, 26).is_ok());
    for row in 8..32 {
        for n in 0..PIECES_KEPT as u32 {
            assert!(take(&mut p, row, n, 25).is_ok(), "{row}: {n}");
        }
    }
    // One job's end frees no region that others share, but its own four are
    // there for the next job of its row.
    p.job_ended(8);
    assert!(take(&mut p, 0, 1_001, 25).is_err());
    assert!(take(&mut p, 8, 1, 25).is_ok());
}

/// Two jobs that take a piece, release it, and have it carved for the next
/// size down keep a region open for each piece they hold. A third job gets
/// its pieces all the same, and so does it once it has given them back, even
/// if the two have put something into its region meanwhile.
#[test]
fn two_jobs_cant_use_up_the_regions() {
    let mut p = clean(16);
    let hoard = |p: &mut Pieces, from: u32| {
        for row in 0..2 {
            for n in 0..32u32 {
                let bits = 25 - (n % 13) as u8;
                if take_soon(p, row, from + n, bits).is_err() {
                    continue;
                }
                if take_soon(p, row, 1_000, bits).is_ok() {
                    give_back(p, row, 1_000);
                }
            }
        }
    };
    hoard(&mut p, 0);
    for round in 0..4 {
        let whole = p.whole_originals();
        assert!(whole > 1, "the test has no memory left");
        for n in 0..4 {
            let got = take_soon(&mut p, 2, n, 12);
            assert!(got.is_ok(), "round {round}, piece {n}: {got:?}");
        }
        hoard(&mut p, 100 * (round + 1));
        (0..4).for_each(|n| give_back(&mut p, 2, n));
    }
}

/// [`take`], once W has done what it waits for.
fn take_soon(p: &mut Pieces, row: usize, number: u32, bits: u8) -> Result<u64, NoPiece> {
    for _ in 0..10 {
        match take(p, row, number, bits) {
            Err(NoPiece::Soon { .. }) => drop(work(p)),
            got => return got,
        }
    }
    panic!("it never comes");
}

/// A job may release a piece and then die, and the kernel then refuses the
/// take-back. Its end returns the piece, and the original is whole again.
#[test]
fn a_piece_of_a_dying_job_comes_back_with_its_end() {
    let mut p = clean(2);
    let a = take(&mut p, 0, 1, 14).unwrap();
    p.release(0, 1, true).unwrap();
    assert!(matches!(p.next_task(None), Some(Task::TakeBack { .. })));
    p.done(Ended::Dying);
    // Nobody else gets it before.
    assert_eq!(p.piece(0, 1), Some((a, 14)));
    assert_eq!(p.whole_originals(), 1);
    p.job_ended(0);
    assert_eq!(p.whole_originals(), 2);
    assert_eq!(take(&mut p, 1, 1, 14), Ok(a));
}

/// Nobody knows when a job's pieces are free that S can't see any more, so
/// no other job gets one, but for one that W has just taken back.
#[test]
fn a_lost_jobs_pieces_stay_as_they_are() {
    for how in [Ended::Done, Ended::InUse, Ended::Dying, Ended::Failed] {
        let mut p = clean(3);
        let a = take(&mut p, 0, 1, 14).unwrap();
        let b = take(&mut p, 0, 2, 14).unwrap();
        p.release(0, 1, true).unwrap();
        p.next_task(None).unwrap();
        p.job_lost(0);
        p.job_ended(0);
        p.done(how);
        let next = take(&mut p, 1, 1, 14).unwrap();
        assert_eq!(next == a, how == Ended::Done, "{how:?}");
        assert_ne!(next, b);
        p.job_ended(1);
        work(&mut p);
        assert_eq!(p.whole_originals(), 2);
    }
}

/// Free pieces of many sizes fill the slots, and W empties them again.
#[test]
fn free_pieces_give_up_their_slots() {
    let mut p = clean(8);
    // Each keeps the region from being all free.
    take(&mut p, 31, 0, 12).unwrap();
    let (mut did, mut lent) = (Vec::new(), 0);
    for round in 0..40 {
        let bits = 12 + (round % 8) as u8;
        for row in 0..6 {
            for n in 0..32 {
                for _ in 0..100 {
                    match take(&mut p, row, n, bits) {
                        Err(NoPiece::Soon { .. }) => did.extend(work(&mut p)),
                        // Its share of the regions is used up.
                        Err(NoPiece::Most) if n >= 4 => break,
                        got => {
                            assert!(got.is_ok(), "round {round}, {row}: {n}: {got:?}");
                            lent += 1;
                            break;
                        }
                    }
                }
            }
        }
        (0..6).for_each(|row| p.job_ended(row));
    }
    assert!(lent > 40 * 150, "{lent}");
    let kept = |t: &Task| matches!(t, Task::KeepOriginal { reset: false, .. });
    assert!(did.iter().any(kept));
    assert!(did.iter().any(|t| matches!(t, Task::Drop { .. })));
}

// The helper's order.

#[test]
fn the_helpers_order() {
    let mut p = pool(&[
        (26, true),
        (26, false),
        (26, true),
        (26, true),
        (26, true),
        (26, true),
    ]);
    // A free piece of 25 bits in a shared region.
    take(&mut p, 0, 1, 25).unwrap();
    take(&mut p, 0, 2, 24).unwrap();
    take(&mut p, 0, 5, 24).unwrap();
    p.release(0, 1, true).unwrap();
    // The first task is to clean one for the stock.
    let next = |p: &mut Pieces, fixed| {
        let t = p.next_task(fixed);
        assert_eq!(p.next_task(fixed), None, "one at a time");
        t
    };
    let fixed = Some(Fixed::Row(3));
    assert!(matches!(
        next(&mut p, fixed),
        Some(Task::KeepOriginal { .. })
    ));
    p.done(Ended::Done);
    assert!(matches!(next(&mut p, None), Some(Task::TakeBack { .. })));
    p.done(Ended::Done);
    // Now everything at once: a piece waits, one is to go back, a row is to
    // be deleted, the stock is empty and the store is short.
    assert_eq!(take(&mut p, 0, 3, 12), Err(NoPiece::Soon { resets: 25 }));
    let Supply::Now(o) = p.for_store(1, true) else {
        panic!();
    };
    p.given(o, true);
    assert_eq!(p.for_store(1, true), Supply::Coming);
    p.release(0, 2, true).unwrap();
    let order: Vec<Task> = (0..5)
        .map(|i| {
            let t = next(&mut p, (i < 4).then_some(Fixed::Row(3))).unwrap();
            let of_rows = p.done(Ended::Done);
            assert_eq!(of_rows.is_some(), matches!(t, Task::Delete(_)));
            if i == 0 {
                p.store_has_enough();
            }
            t
        })
        .collect();
    assert!(
        matches!(
            order[..],
            [
                Task::Give { .. },
                Task::KeepOriginal { reset: true, .. },
                Task::TakeBack { .. },
                Task::Delete(Fixed::Row(3)),
                Task::Merge { reset: true, .. },
            ]
        ),
        "{order:?}"
    );
}

/// A job that keeps releasing doesn't put off another's piece for good.
#[test]
fn taking_back_goes_round() {
    let mut p = clean(2);
    for n in 0..3 {
        take(&mut p, 0, n, 12).unwrap();
    }
    let last = p.piece(0, 2).unwrap().0;
    p.release(0, 0, true).unwrap();
    p.release(0, 2, true).unwrap();
    for round in 0..5 {
        let Some(Task::TakeBack { base, .. }) = p.next_task(None) else {
            panic!();
        };
        p.done(Ended::Done);
        if base == last {
            return;
        }
        // The first piece is taken and released again.
        take(&mut p, 0, 10 + round, 12).unwrap();
        p.release(0, 10 + round, true).unwrap();
    }
    panic!("the last one was never taken back");
}
