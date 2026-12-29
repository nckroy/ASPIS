// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The card's logic against a model of controller and card.

mod model;

use aspis_sdcard::register::CAPABILITIES;
use aspis_sdcard::{Card, Facts, Failed, MOST, REQUEST_US, SILENCE_US, START_US, Unusable, status};

use model::{Fault, IDENTITY, Model, SECTORS, Sector};

fn started(model: Model) -> Card<Model> {
    let mut card = Card::new(model);
    card.start().expect("it starts");
    card.host().commands.clear();
    card
}

fn pattern(n: usize) -> Sector {
    core::array::from_fn(|i| (n * 31 + i * 7 + i / 256) as u8)
}

fn facts() -> Facts {
    Facts {
        sectors: SECTORS,
        read_only: false,
        identity: IDENTITY,
        fast: true,
    }
}

#[test]
fn a_card_starts() {
    let mut card = Card::new(Model::new());
    assert_eq!(card.start(), Ok(facts()));
    assert_eq!(card.host().hz(), Some(50_000_000));
    // Once more, whatever it is at.
    assert_eq!(card.start(), Ok(facts()));

    let mut m = Model::new();
    m.protected = true;
    assert!(Card::new(m).start().unwrap().read_only);
}

/// One without high speed, and one that offers it and then doesn't switch.
#[test]
fn a_card_that_stays_slow() {
    for (fast, switches) in [(false, true), (true, false)] {
        let mut m = Model::new();
        (m.fast, m.switches) = (fast, switches);
        let mut card = Card::new(m);
        assert!(!card.start().unwrap().fast);
        assert_eq!(card.host().hz(), Some(25_000_000));
        card.read(0, 2, |_, _| {}).unwrap();
    }
}

#[test]
fn an_empty_slot() {
    let mut m = Model::new();
    m.present = false;
    let mut card = Card::new(m);
    let before = card.host().now;
    assert_eq!(card.start(), Err(Failed::NoCard));
    assert!(card.host().now - before < 100_000_000, "it is said at once");
    assert_eq!(card.read(0, 1, |_, _| {}), Err(Failed::OutOfRange));
    // Somebody puts one in.
    card.host().present = true;
    assert_eq!(card.start(), Ok(facts()));
}

#[test]
fn cards_that_cant_be_used() {
    let unusable = |change: fn(&mut Model)| {
        let mut m = Model::new();
        change(&mut m);
        let before = m.now;
        let mut card = Card::new(m);
        let e = card.start().unwrap_err();
        assert!(card.host().now - before < (START_US + SILENCE_US) * 1_000);
        e
    };
    let size = Failed::Unusable(Unusable::Size);
    assert_eq!(unusable(|m| m.large = false), size);
    assert_eq!(unusable(|m| m.knows_voltage = false), size);
    assert_eq!(unusable(|m| m.format = 0x00), size);
    assert_eq!(unusable(|m| m.format = 0x80), size);
    let never = Failed::Unusable(Unusable::NeverReady);
    assert_eq!(unusable(|m| m.ready_after_us = u64::MAX / 1_000), never);
    let locked = Failed::Unusable(Unusable::Locked);
    assert_eq!(unusable(|m| m.locked = true), locked);
    let clock = Failed::Unusable(Unusable::NoClock);
    let no_clock = |m: &mut Model| _ = m.registers.insert(CAPABILITIES, 0x45ee_0032);
    assert_eq!(unusable(no_clock), clock);
}

#[test]
fn it_reads_what_it_wrote() {
    let mut card = started(Model::new());
    for (sector, count) in [
        (0, 1),
        (7, 2),
        (4096, 512),
        (SECTORS - 1, 1),
        (SECTORS - 8, 8),
    ] {
        let mut asked = Vec::new();
        let done = card.write(sector, count, |n, to| {
            asked.push(n);
            *to = pattern(n + sector as usize);
        });
        assert_eq!(done, Ok(()));
        assert!(asked.into_iter().eq(0..count as usize));
        let now = card.host().now;
        assert!(now >= card.host().busy_until, "the card has it");
        let mut got = Vec::new();
        let done = card.read(sector, count, |n, from| got.push((n, *from)));
        assert_eq!(done, Ok(()));
        let all = (0..count as usize).map(|n| (n, pattern(n + sector as usize)));
        assert!(got.into_iter().eq(all));
    }
    assert_eq!(card.host().kept.len(), 1 + 2 + 512 + 8);
    card.check().unwrap();
}

#[test]
fn what_is_out_of_range() {
    let mut card = started(Model::new());
    for (sector, count) in [
        (0, 0),
        (0, MOST + 1),
        (0, u32::MAX),
        (SECTORS, 1),
        (SECTORS - 1, 2),
        (u64::MAX, 1),
        (1 << 32, 1),
    ] {
        let nothing = Err(Failed::OutOfRange);
        assert_eq!(card.read(sector, count, |_, _| panic!()), nothing);
        assert_eq!(card.write(sector, count, |_, _| panic!()), nothing);
    }
    assert_eq!(card.host().commands, []);
}

/// Each command of a start fails in each way. The start ends in time, and the next
/// one is as if nothing had been.
#[test]
fn a_start_that_fails() {
    for index in [0, 8, 55, 41, 2, 3, 9, 7, 6, 13] {
        for fault in [
            Fault::NoAnswer,
            Fault::Status(1 << 17),
            Fault::Silent,
            Fault::State(1 << 19),
        ] {
            let mut m = Model::new();
            m.fault = Some((index, None, fault));
            let before = m.now;
            let mut card = Card::new(m);
            let first = card.start();
            assert!(card.host().now - before < (START_US + 2 * SILENCE_US) * 1_000);
            let what = format!("{index} {fault:?}: {first:?}");
            match (index, fault) {
                // Only an answer that has the card's state says so; the others
                // look for what they need.
                (_, Fault::State(_)) => {}
                // A card that is older than the question.
                (8, Fault::NoAnswer) => {
                    assert_eq!(first, Err(Failed::Unusable(Unusable::Size)), "{what}");
                }
                (55 | 41, Fault::NoAnswer) => assert_eq!(first, Err(Failed::NoCard), "{what}"),
                (_, Fault::NoAnswer) => assert_eq!(first, Err(Failed::NoAnswer), "{what}"),
                (_, Fault::Silent) => assert_eq!(first, Err(Failed::Late), "{what}"),
                (_, Fault::Status(s)) => {
                    let said = s | status::FAILED;
                    assert_eq!(first, Err(Failed::Controller(said)), "{what}");
                }
            }
            card.host().fault = None;
            assert_eq!(card.start(), Ok(facts()), "after {what}");
        }
    }
}

/// A request fails at its command, at each of its blocks and at its end. It says
/// so, in time, and after a start the card serves again.
#[test]
fn a_request_that_fails() {
    let crc = 1 << 21;
    for (index, reads) in [(18, true), (25, false)] {
        for (block, fault, expected) in [
            (None, Fault::NoAnswer, Failed::NoAnswer),
            (None, Fault::Silent, Failed::Late),
            (Some(0), Fault::Silent, Failed::Late),
            (Some(3), Fault::Silent, Failed::Late),
            (
                Some(3),
                Fault::Status(crc),
                Failed::Controller(crc | status::FAILED),
            ),
        ] {
            let mut card = started(Model::new());
            card.write(0, 4, |n, to| *to = pattern(n)).unwrap();
            card.host().fault = Some((index, block, fault));
            let before = card.host().now;
            let mut blocks = 0;
            let done = match reads {
                true => card.read(0, 4, |n, from| {
                    assert_eq!(*from, pattern(n));
                    blocks += 1;
                }),
                false => card.write(0, 4, |n, to| *to = pattern(n)),
            };
            assert_eq!(done, Err(expected), "{index} {block:?} {fault:?}");
            assert!(card.host().now - before < (REQUEST_US + SILENCE_US) * 1_000);
            if reads {
                assert_eq!(blocks, block.unwrap_or(0));
            }
            assert_eq!(card.start(), Ok(facts()));
            card.write(0, 4, |n, to| *to = pattern(n)).unwrap();
            card.read(0, 4, |n, from| assert_eq!(*from, pattern(n)))
                .unwrap();
        }
    }
}

/// The card finds an error in what it was given, and says so when it is asked for
/// its state: the write failed, though every block was taken.
#[test]
fn a_write_that_the_card_couldnt_keep() {
    for error in [1 << 31, 1 << 26, 1 << 21, 1 << 20, 1 << 19] {
        let mut card = started(Model::new());
        card.host().fault = Some((13, None, Fault::State(error)));
        let done = card.write(9, 1, |_, to| to.fill(1));
        assert!(matches!(done, Err(Failed::Card(s)) if s & error != 0));
    }
}

/// A card that takes long to write isn't given up, and one that never ends is.
#[test]
fn a_busy_card() {
    let mut card = started(Model::new());
    card.host().busy_us = REQUEST_US / 2;
    card.write(0, 1, |_, to| to.fill(1)).unwrap();
    card.host().busy_us = 100 * REQUEST_US;
    let before = card.host().now;
    assert_eq!(card.write(0, 1, |_, to| to.fill(1)), Err(Failed::Late));
    let took = card.host().now - before;
    assert!((REQUEST_US * 1_000..(REQUEST_US + SILENCE_US) * 1_000).contains(&took));
}

/// While the card works, the driver sleeps, and doesn't ask all the time.
#[test]
fn it_sleeps_while_the_card_works() {
    let mut card = started(Model::new());
    card.write(0, 1, |_, to| to.fill(1)).unwrap();
    let m = card.host();
    assert!(m.waits > 0);
    let asks = m.commands.iter().filter(|&&c| c == 13).count();
    assert!(asks <= 7, "{asks} questions in 2.5 ms");
}
