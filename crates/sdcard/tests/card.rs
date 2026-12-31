// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The card's logic against a model of controller and card.

mod model;

use aspis_sdcard::register::CAPABILITIES;
use aspis_sdcard::{Card, Facts, Failed, MOST, REQUEST_US, SILENCE_US, START_US, Unusable, status};

use model::{Fault, IDENTITY, Lie, Model, SECTORS, Sector};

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
                // It answered before, so the slot isn't empty.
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

/// The card says an error in its answer to the command that ends a transfer, and not
/// again when it is asked for its state.
#[test]
fn an_error_that_is_said_at_the_end() {
    for error in [31, 30, 29, 26, 23, 22, 21, 20, 19].map(|bit| 1 << bit) {
        let mut card = started(Model::new());
        card.host().lies.push((0, Lie::Ends(error)));
        let done = card.write(9, 2, |_, to| to.fill(1));
        assert!(matches!(done, Err(Failed::Card(s)) if s & error != 0));

        let mut card = started(Model::new());
        card.host().lies.push((0, Lie::Ends(error)));
        let done = card.read(9, 2, |_, _| {});
        assert!(matches!(done, Err(Failed::Card(s)) if s & error != 0));
        // One block has no such command, and what is left there says nothing.
        assert_eq!(card.read(9, 1, |_, _| {}), Ok(()));
        assert_eq!(card.write(9, 1, |_, to| to.fill(1)), Ok(()));
    }
}

/// An error that the card only marks while one sector is read fails that read, and not the good write after it.
#[test]
fn a_read_of_one_sector_that_the_card_marks() {
    let mut card = started(Model::new());
    card.host().fault = Some((13, None, Fault::State(1 << 21)));
    let done = card.read(9, 1, |_, _| {});
    assert!(matches!(done, Err(Failed::Card(s)) if s >> 21 & 1 == 1));
    assert_eq!(card.write(9, 1, |_, to| to.fill(1)), Ok(()));
}

/// A card that is read to its end may say that it was asked for more. Any other error
/// counts there too, and that one counts everywhere else.
#[test]
fn a_read_to_the_end_of_the_card() {
    let mut card = started(Model::new());
    assert_eq!(card.read(SECTORS - 2, 2, |_, _| {}), Ok(()));
    assert_eq!(card.host().told[&12][0] >> 31, 1);
    card.host().commands.clear();
    card.host().lies.push((0, Lie::Ends(1 << 21)));
    let done = card.read(SECTORS - 2, 2, |_, _| {});
    assert!(matches!(done, Err(Failed::Card(_))));

    let mut card = started(Model::new());
    card.host().lies.push((0, Lie::Ends(1 << 31)));
    let done = card.write(SECTORS - 2, 2, |_, to| to.fill(1));
    assert!(matches!(done, Err(Failed::Card(_))));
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

/// A card that keeps the line busy at each command, a little less long each time
/// than it may be silent, can't add these times up: the start is over in time.
#[test]
fn a_card_that_holds_the_line() {
    let mut m = Model::new();
    m.ready_after_us = 0;
    let us = SILENCE_US * 9 / 10;
    // From the first command after the card said that it is ready.
    m.lies = (4..50).map(|n| (n, Lie::Holds(us))).collect();
    let before = m.now;
    let mut card = Card::new(m);
    assert_eq!(card.start(), Err(Failed::Late));
    let took = card.host().now - before;
    assert!(took < (START_US + SILENCE_US) * 1_000, "{took} ns");

    // One that does it once is only slow.
    card.host().lies.clear();
    card.host().commands.clear();
    card.host().lies.push((6, Lie::Holds(us)));
    assert_eq!(card.start(), Ok(facts()));
}

/// Cards that lie, each in one way: what they say is taken, or refused, in time.
/// The fuzz target `sdcard-answers` has them lie in all ways.
#[test]
fn cards_that_lie() {
    let lying = |lie: (usize, Lie)| {
        let mut m = Model::new();
        m.ready_after_us = 0;
        m.lies.push(lie);
        Card::new(m)
    };
    // A start's commands are 0, 8, 55, 41, 2, 3, 9, 7, 55, 6, 6, 6 and 13. The
    // size begins at bit 8 of the seventh answer's second word.
    let mut card = lying((6, Lie::Answer(1, 1 << 8)));
    let said = card.start().unwrap().sectors;
    assert_ne!(said, SECTORS);
    assert_eq!(said, card.host().sectors);
    // It says that it knows no high speed.
    let mut card = lying((10, Lie::Data(3, 2 << 8)));
    assert!(!card.start().unwrap().fast);
    // It is taken out in the middle, and is there again at the next start.
    let mut card = lying((7, Lie::Gone(true)));
    assert_eq!(card.start(), Err(Failed::NoAnswer));
    card.host().lies = vec![(card.host().commands.len(), Lie::Gone(false))];
    assert_eq!(card.start(), Ok(facts()));

    // Its blocks are late, and so is the end. Four and the end fit into the time,
    // and ten don't.
    for (count, expected) in [(4, Ok(())), (10, Err(Failed::Late))] {
        let mut card = started(Model::new());
        card.host().lies.push((0, Lie::Slow(SILENCE_US * 9 / 10)));
        let before = card.host().now;
        assert_eq!(card.read(0, count, |_, _| {}), expected);
        assert!(card.host().now - before < (REQUEST_US + SILENCE_US) * 1_000);
    }
    // All blocks are there, and the end never comes.
    let mut card = started(Model::new());
    let end = Lie::Fault(Some(4), Fault::Silent);
    card.host().lies.push((0, end));
    assert_eq!(card.read(0, 4, |_, _| {}), Err(Failed::Late));
    assert_eq!(card.host().sent.len(), 4);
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
