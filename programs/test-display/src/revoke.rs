// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that takes its buffer's memory back: before the driver copies
//! from it, [`LOST`] times in a row, and in the middle of a copy. The driver
//! must answer `buffer_lost` and go on (ADR 0080, rule 3;
//! `aspis_rt::row_copier`).
//!
//! **The middle is seen, not guessed.** In each of [`ROUNDS`] rounds the
//! client presents the whole screen in a new color. A second thread looks at
//! the screen until one row has it, another one in each round, and revokes
//! then. A round **overlapped** when the first row is new, the last isn't,
//! and the answer is `buffer_lost`. One must have.
//!
//! **The driver is caught at its loads.** A new buffer's first copy takes a
//! page fault for each page, and this table's driver has a copier of 1 ms in
//! 20 (`tools/boot-manifest/src/test_display.rs`). So the copy stands still
//! many times, for most of its time, at a load or in a fault of one.
//!
//! Then come buffers whose rows lie far apart ([`crate::wide`]).
//!
//! After that the pages go missing in the other ways ([`crate::missing`]), in
//! rounds of the same kind, until each way was [`CAUGHT`] times during a copy.
//! The last frame of all is a lost one. The next client finds each of its own
//! pixels on the screen, and none of these ([`crate::end`]).

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_driver::{Process, now_ms, say, sleep_ms, stay};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::memory::v1 as memory;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Kernel, Rt};
use idl_rt::cap::Rights;
use idl_rt::kernel::Slot;

use crate::display::{Display, Why};
use crate::missing::{self, Means, WAYS};
use crate::screen::{Canvas, Glass};
use crate::thread::{self, Share};
use crate::wide;

const ROUNDS: u64 = 16;
/// The frames whose buffer is gone, one after the other, each of a buffer of
/// its own. The driver has fewer slots than that, so one that kept a slot for
/// each would end.
const LOST: u32 = 200;
/// The row that the second thread looks at is so many below the last
/// round's, and starts again at the top after [`PLACES`] rounds.
const APART: u64 = 40;
const PLACES: u64 = 8;
/// The rounds of each other way: until so many were lost during a copy, and
/// at most so many. Those look at a row in the first [`missing::ROWS`].
const CAUGHT: u64 = 2;
const MOST: u64 = 64;
const LAST: u64 = ROUNDS + MOST * WAYS.len() as u64;
/// The most time for a row to show.
const SEEN_MS: u64 = 10_000;

/// The second thread's.
const SHARE: Share = Share {
    core: 2,
    budget_us: 2_000,
    period_us: 20_000,
};

/// The round that is to be watched, and the one whose memory was taken back.
/// The first is round 1.
static WATCH: AtomicU64 = AtomicU64::new(0);
static TAKEN: AtomicU64 = AtomicU64::new(0);
/// The way of the rounds after [`ROUNDS`], by its place in [`WAYS`].
static WAY: AtomicU64 = AtomicU64::new(0);

/// What the second thread needs.
struct Watch {
    glass: Glass,
    /// The capability that the driver's comes from.
    lent: CSlot,
    means: Means,
}

static GIVEN: Handoff<Watch> = Handoff::new();

/// The color of a round, whose last octet no other client has. No two that are
/// near each other are the same.
fn color(round: u64) -> [u8; 4] {
    [round as u8, 0xa0, !(round as u8), 0x5a]
}

extern "C" fn watch(_: u64) -> ! {
    let (Some(w), Some(kernel)) = (GIVEN.take(), Rt::new()) else {
        panic!("a thread with nothing to do");
    };
    for round in 1..=LAST {
        assert!(
            thread::comes(&WATCH, round, 2 * SEEN_MS),
            "no round {round}"
        );
        let apart = if round <= ROUNDS { APART } else { 1 };
        let y = (apart * (round % PLACES)) as u32;
        let until = now_ms() + SEEN_MS;
        while w.glass.first(y) != color(round) {
            assert!(now_ms() < until, "row {y} of round {round} never shows");
            sleep_ms(1);
        }
        if round <= ROUNDS {
            assert!(kernel.revoke(w.lent), "the memory can't be taken back");
        } else {
            let Some(way) = WAYS.get(WAY.load(Ordering::Acquire) as usize) else {
                panic!("no such way");
            };
            w.means.take(*way, &kernel);
        }
        TAKEN.store(round, Ordering::Release);
    }
    stay()
}

/// What became of the rows.
fn rows(glass: &Glass, round: u64) -> (bool, bool) {
    let new = |y| glass.first(y) == color(round);
    (new(0), new(glass.size.height - 1))
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let glass = Glass::open(p);
    let canvas = Canvas::make(p, glass.size);
    let height = glass.size.height;
    assert!(APART * PLACES < u64::from(height), "{height} rows");
    let whole = [glass.size.whole()];
    let lent = p.slot();
    if let Err(e) = p.caller.kernel.copy(canvas.memory, lent, Rights::READ) {
        panic!("no copy for the driver: {e:?}");
    }
    let mut binder = Binder::new(p.caller, p.named("display"));
    let mut display = Display::open(&mut binder);
    // The clients before this one have ended, and their claims with them.
    assert_eq!(display.claim(), Ok(None));

    // Before the copy, in both ways: nothing is drawn.
    canvas.draw(height, |_, _| color(0));
    let buffer = canvas.import(&mut display, &lent);
    assert!(p.caller.kernel.revoke(lent));
    assert_eq!(display.present(buffer, &whole), Err(Why::BufferLost));
    // The boot monitor asks now what the driver's job uses, and again once
    // this client has passed.
    say!(p, "one frame is lost");
    assert_eq!(display.drop_buffer(buffer), Ok(()));
    for _ in 0..LOST {
        let buffer = canvas.import(&mut display, &lent);
        assert!(p.caller.kernel.revoke(lent));
        assert_eq!(display.present(buffer, &whole), Err(Why::BufferLost));
        assert_eq!(display.drop_buffer(buffer), Ok(()));
    }
    say!(
        p,
        "{LOST} frames of memory that is gone are lost, one after the other"
    );
    let buffer = canvas.import(&mut display, &lent);
    let object = Memory::from(Slot(canvas.memory.address));
    if let Err(e) = memory::Calls::decommit(&object, 0, 1) {
        panic!("decommit: {e:?}");
    }
    assert_eq!(display.present(buffer, &whole), Err(Why::BufferLost));
    assert_eq!(display.drop_buffer(buffer), Ok(()));
    let means = Means::make(p, &canvas);
    missing::before(p, &means, (&mut display, &canvas), color(0));
    assert_eq!(rows(&glass, 0), (false, false));
    say!(p, "memory that is gone before the copy draws nothing");

    let given = Watch {
        glass: Glass::open(p),
        lent,
        means,
    };
    assert!(GIVEN.put(given).is_ok());
    thread::start(p, SHARE, watch);
    let mut overlapped = 0;
    for round in 1..=ROUNDS {
        canvas.draw(height, |_, _| color(round));
        let buffer = canvas.import(&mut display, &lent);
        WATCH.store(round, Ordering::Release);
        let answer = display.present(buffer, &whole);
        let taken = thread::comes(&TAKEN, round, 2 * SEEN_MS);
        assert!(taken, "round {round}: {answer:?}, and nothing taken back");
        match (answer, rows(&glass, round)) {
            (Err(Why::BufferLost), (true, false)) => overlapped += 1,
            // It was quicker than the second thread, but for the rest of the
            // last row, or for nothing.
            (Err(Why::BufferLost) | Ok(_), (true, true)) => {}
            other => panic!("round {round}: {other:?}"),
        }
        assert_eq!(display.drop_buffer(buffer), Ok(()));
    }
    say!(p, "{ROUNDS} rounds: {overlapped} lost in the middle");
    assert!(overlapped > 0, "no overlap");

    wide::run(p, &mut display, &canvas, &glass, color(0));

    // The pages of the rest are wanted for the pager's.
    let whole = Canvas::pages(&canvas.size);
    if let Err(e) = memory::Calls::decommit(&object, 0, whole) {
        panic!("decommit: {e:?}");
    }
    let mut round = ROUNDS;
    for (n, way) in (0..).zip(WAYS) {
        WAY.store(n, Ordering::Release);
        let (mut rounds, mut caught) = (0, 0);
        while caught < CAUGHT && rounds < MOST {
            (round, rounds) = (round + 1, rounds + 1);
            let begin = || WATCH.store(round, Ordering::Release);
            let taken = || assert!(thread::comes(&TAKEN, round, 2 * SEEN_MS));
            caught += u64::from(missing::during(
                &p.caller.kernel,
                &means,
                way,
                (&mut display, &canvas, &glass),
                color(round),
                (begin, taken),
            ));
        }
        say!(p, "{way:?}: {caught} of {rounds} in the middle");
        assert!(caught > 0, "{way:?}: no overlap");
    }
    assert!(display.close());
    say!(p, "passed");
    0
}
