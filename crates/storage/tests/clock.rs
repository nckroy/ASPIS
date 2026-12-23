// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is due when: the order of the pieces, the times of checkpoints, a
//! flood of messages, that an idle server waits without a deadline, and that
//! a busy one isn't deaf to the memory server.

use aspis_storage::clock::{
    CHECKPOINT_SECONDS, Clock, DEAF_MS, FLOOD, LISTEN_MS, Next, Piece, Wants,
};
use aspis_store::testing::{Rng, runs};

const HZ: u64 = 1_000;
const PERIOD: u64 = CHECKPOINT_SECONDS * HZ;
const NOTHING: Wants = Wants {
    evict: false,
    checkpoint: false,
    second: false,
    work: false,
    offline: false,
};
const ALL: Wants = Wants {
    evict: true,
    checkpoint: true,
    second: true,
    work: true,
    offline: false,
};

fn receive(until: impl Into<Option<u64>>) -> Next {
    Next::Receive {
        until: until.into(),
    }
}

#[test]
fn an_idle_server_waits_for_ever() {
    let mut c = Clock::new(100, HZ);
    assert_eq!(c.next(100, &NOTHING), receive(None));
    c.nothing();
    assert_eq!(c.next(1 << 40, &NOTHING), receive(None));
    c.message();
    assert_eq!(c.next(1 << 41, &NOTHING), receive(None));
}

/// The first piece that waits, and one receive before each.
#[test]
fn the_order_of_the_pieces() {
    let mut c = Clock::new(100, HZ);
    let mut wants = ALL;
    for (piece, take) in [
        (Piece::Evict, (|w| w.evict = false) as fn(&mut Wants)),
        (Piece::Checkpoint, |w| w.checkpoint = false),
        (Piece::Work, |w| w.work = false),
    ] {
        // A deadline that is past: only a message that waits is taken.
        assert_eq!(c.next(200, &wants), receive(200));
        c.nothing();
        assert_eq!(c.next(200, &wants), Next::Do(piece));
        c.did();
        assert_eq!(c.next(200, &wants), receive(200));
        take(&mut wants);
    }
    // What is left is the second root record's.
    assert_eq!(c.next(200, &wants), receive(100 + PERIOD));
}

#[test]
fn a_change_is_in_a_checkpoint_after_five_seconds() {
    let mut c = Clock::new(0, HZ);
    c.changed(1_000);
    c.changed(4_000);
    assert_eq!(c.next(4_000, &NOTHING), receive(1_000 + PERIOD));
    c.nothing();
    assert_eq!(c.next(5_999, &NOTHING), receive(6_000));
    assert_eq!(c.next(6_000, &NOTHING), Next::Do(Piece::Checkpoint));
    c.did();
    c.checkpointed(6_010);
    assert_eq!(c.next(6_010, &NOTHING), receive(None));
    // The store makes some by itself. They count too.
    c.changed(7_000);
    c.checkpointed(8_000);
    c.changed(9_000);
    assert_eq!(c.next(9_000, &NOTHING), receive(9_000 + PERIOD));
}

/// The second checkpoint comes once, five seconds after the first, and then
/// nothing is due.
#[test]
fn the_second_root_record_follows() {
    let mut c = Clock::new(0, HZ);
    let mut wants = Wants {
        second: true,
        ..NOTHING
    };
    assert_eq!(c.next(10, &wants), receive(PERIOD));
    c.nothing();
    assert_eq!(c.next(PERIOD, &wants), Next::Do(Piece::Checkpoint));
    c.did();
    c.checkpointed(PERIOD + 3);
    wants.second = false;
    assert_eq!(c.next(PERIOD + 3, &wants), receive(None));
    // A change before it doesn't put it off, and the earlier time counts.
    wants.second = true;
    c.changed(PERIOD + 2_000);
    assert_eq!(c.next(PERIOD + 2_000, &wants), receive(2 * PERIOD + 3));
}

#[test]
fn a_flood_puts_nothing_off_for_ever() {
    let mut c = Clock::new(0, HZ);
    let wants = Wants {
        work: true,
        ..NOTHING
    };
    for round in 0..3 {
        for n in 0..FLOOD {
            assert_eq!(c.next(5, &wants), receive(5), "round {round}, {n}");
            c.message();
        }
        assert_eq!(c.next(5, &wants), Next::Do(Piece::Work));
        c.did();
    }
    // With nothing to do, a flood is only messages.
    for _ in 0..3 * FLOOD {
        c.message();
        assert_eq!(c.next(5, &NOTHING), receive(None));
    }
    // What becomes due in a flood is due at once.
    assert_eq!(c.next(6, &wants), Next::Do(Piece::Work));
}

/// A volume that takes no changes gets no checkpoint and no work, so the
/// server doesn't spin. An eviction goes on: it gives memory back.
#[test]
fn a_stopped_volume_has_nothing_due() {
    let mut c = Clock::new(0, HZ);
    c.changed(1);
    let mut wants = Wants {
        offline: true,
        ..ALL
    };
    c.nothing();
    assert_eq!(c.next(1 << 40, &wants), Next::Do(Piece::Evict));
    wants.evict = false;
    assert_eq!(c.next(1 << 40, &wants), receive(None));
}

/// What failed isn't tried again at once.
#[test]
fn a_piece_that_failed_waits() {
    let mut c = Clock::new(0, HZ);
    let wants = Wants {
        checkpoint: true,
        work: true,
        ..NOTHING
    };
    c.nothing();
    assert_eq!(c.next(10, &wants), Next::Do(Piece::Checkpoint));
    c.failed(Piece::Checkpoint, 10);
    c.nothing();
    // The other one isn't held up by it.
    assert_eq!(c.next(10, &wants), Next::Do(Piece::Work));
    c.failed(Piece::Work, 20);
    c.nothing();
    assert_eq!(c.next(20, &wants), receive(10 + PERIOD));
    assert_eq!(
        c.next(10 + PERIOD, &wants),
        Next::Do(Piece::Checkpoint),
        "and then it is"
    );
}

/// A request to evict arrives only in a receive that waits. A commit of a
/// thousand pages leaves over a hundred pieces, which on a slow machine take
/// longer than the memory server waits for a pager.
#[test]
fn work_isnt_deaf_to_the_memory_server() {
    let mut wants = Wants {
        work: true,
        ..NOTHING
    };
    let mut c = Clock::new(0, HZ);
    let (mut now, mut waited, mut waits) = (0, 0, 0);
    while now < 10_000 {
        match c.next(now, &wants) {
            Next::Receive { until } => {
                let until = until.expect("there is work");
                if until > now {
                    assert_eq!(until, now + LISTEN_MS);
                    assert!(now - waited >= DEAF_MS, "sooner than it has to");
                    (now, waited, waits) = (until, until, waits + 1);
                }
                c.nothing();
            }
            Next::Do(piece) => {
                assert_eq!(piece, Piece::Work);
                assert!(now - waited < DEAF_MS, "deaf for {} ms", now - waited);
                now += 40;
                c.did();
            }
        }
    }
    // One in about 7 pieces.
    assert!((25..=40).contains(&waits), "{waits}");

    // The request came. Nothing holds it up now.
    now += 1_000;
    wants.evict = true;
    c.message();
    assert_eq!(c.next(now, &wants), receive(now));
    c.nothing();
    assert_eq!(c.next(now, &wants), Next::Do(Piece::Evict));
}

/// Seeded: whatever comes, the server never waits past a time that is due,
/// but to listen for a moment, never waits without a deadline while something
/// is to do, never lets more than a flood's messages go before a piece that
/// waits, and is never deaf for longer than it may be.
#[test]
fn seeded_rounds() {
    for seed in 0..runs(200) {
        let mut rng = Rng::new(seed);
        let mut now = 1_000;
        let mut c = Clock::new(now, HZ);
        let mut wants = NOTHING;
        // The oldest change that no checkpoint has.
        let mut oldest: Option<u64> = None;
        let mut waiting = 0;
        // When it last waited in vain.
        let mut heard = now;
        for n in 0..2_000 {
            let what = format!("seed {seed}, round {n}");
            wants.evict |= rng.one_in(40);
            let busy = wants.evict || wants.checkpoint || wants.work;
            match c.next(now, &wants) {
                Next::Receive { until } => {
                    assert!(until.is_some() || (!busy && oldest.is_none()), "{what}");
                    let listens = until == Some(now + LISTEN_MS) && now - heard >= DEAF_MS;
                    if busy && !(listens && !wants.evict) {
                        assert!(until.unwrap() <= now, "{what}: it waits");
                    }
                    if let Some(at) = oldest
                        && !listens
                    {
                        assert!(until.unwrap() <= at + PERIOD, "{what}: too late");
                    }
                    if rng.one_in(3) {
                        waiting += u32::from(busy);
                        assert!(waiting <= FLOOD, "{what}: a flood");
                        now += rng.below(5);
                        c.message();
                        if rng.one_in(2) {
                            c.changed(now);
                            oldest.get_or_insert(now);
                            wants.work |= rng.one_in(4);
                            wants.checkpoint |= rng.one_in(30);
                        }
                    } else {
                        // Without a deadline, a message does come.
                        let end = until.map_or(now + 9, |at| at.max(now));
                        if until.is_some() && end - now >= LISTEN_MS {
                            heard = end;
                        }
                        now = end;
                        c.nothing();
                    }
                }
                Next::Do(piece) => {
                    let deaf = now - heard >= DEAF_MS && piece != Piece::Evict;
                    assert!(!deaf || waiting == FLOOD, "{what}: deaf");
                    waiting = 0;
                    now += rng.below(20);
                    c.did();
                    match piece {
                        Piece::Evict => wants.evict = false,
                        Piece::Work => wants.work = rng.one_in(2),
                        Piece::Checkpoint => {
                            assert!(!wants.evict, "{what}: an eviction goes first");
                            c.checkpointed(now);
                            oldest = None;
                            wants.checkpoint = false;
                            wants.second = !wants.second && rng.one_in(2);
                        }
                    }
                }
            }
        }
    }
}
