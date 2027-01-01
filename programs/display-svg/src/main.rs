// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Display SVG, the display server (C45a, step D3; ADR 0010; ADR 0011; ADR
//! 0103, proposed): it serves `aspis.screen/1` to the window manager and
//! `aspis.surface/1` to whom that hands a surface, draws all surfaces into one
//! picture, and shows it through the display's driver. All that can be tested
//! on the host is `aspis-display-svg`'s.
//!
//! | Thread | Waits for | Does |
//! |---|---|---|
//! | [`keys`], a worker of the main thread's | its endpoint and its bell | answers every call, says who gets the keys, reads the kernel's log for the console's surface |
//! | [`drawing`] | its bell | checks batches, measures text, draws, and alone calls the display's driver |
//! | [`fonts`], on a node with a font service | its bell | fetches fonts and letters, and alone calls the font service |
//! | main, as the log's [`waker`] | the kernel's log | rings the bell of the first |
//!
//! The first can't be the main thread: a process may bind no eventcount to that
//! one (`aspis_driver::worker`).
//!
//! **No wait is without an end:**
//!
//! | Who waits | For | What ends it |
//! |---|---|---|
//! | keys | a call, or its bell | It has nothing else to do. A key that repeats, the console's next turn and a full ring each give it a time |
//! | keys, at the start | each display's driver, until one has an output | An answer, the driver's end, or 100 s, up to 20 times. Then it asks the next, and after the last the run ends |
//! | keys, at a `stop` | the thread that draws | That one's piece of work, or 2 s |
//! | both | room in the other's ring | They don't wait. The message stays where it is, and is offered again after 5 ms |
//! | drawing | its bell | It has nothing else to do. The text cursor's time, a full ring and the next look for the driver each give it a time |
//! | drawing | an answer of the display's driver | The answer, the driver's end, or 100 s. The root server ends a driver that hangs before that |
//! | drawing | its buffer | The driver, which has it copied when it answers, or 1 s |
//! | fonts | its bell | It has nothing else to do. The next look for new fonts gives it a time |
//! | fonts | an answer of the font service | The answer, the service's end, or 1 s |
//! | either | the log to take a line | 50 times 20 ms. Then the line is dropped |
//! | main | the display to be this process's | Nothing, on a node where no window manager comes. It has nothing to do then |
//! | main | a record of the log | The record, or 1 s |
//!
//! **Nobody waits for a letter.** The thread that draws leaves a wish, and draws the
//! letter where it belongs once it came. Until the first font is there text is drawn
//! with the console's letters, in cells of the size that it will have then. When the
//! font service ends, all that was fetched stays, and what is missing comes with its
//! next run.
//!
//! **When the window manager ends,** the root server ends its grant's sessions
//! at the endpoint here, and with its session every surface goes, and the focus
//! (`Desk::settle`). Nobody gets a key from then on, and the next frame is the
//! plain ground. If the root server's call can't be answered in time, it comes
//! again, and at the latest the next window manager's `open` does the same.
//!
//! **What it can't do without ends the run,** as in a driver, and the log says
//! where in the program that was. The next run has no surface, and begins the console's text with the
//! log's oldest record.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value.
#![allow(clippy::result_large_err)]

extern crate alloc;

mod display;
mod drawing;
mod fonts;
#[cfg(aspis_test_build)]
mod input;
mod keys;
mod letters;
#[cfg(aspis_test_build)]
mod meter;
mod shared;
mod threads;
#[cfg(aspis_test_build)]
mod timed;
mod waker;

use aspis_display_svg::shares::{CORE, KEYS, PERIOD_US, WAKER, WHOLE_US};
use aspis_driver::worker::{self, Beside, Budget, Share};
use aspis_rt::start::Start;

use threads::budget;

fn main(start: &mut Start<'_>) -> u64 {
    let share = Share {
        core: CORE,
        whole: Budget {
            budget_us: WHOLE_US.into(),
            period_us: PERIOD_US.into(),
        },
        priority: KEYS.priority,
    };
    let beside = Beside {
        budget: budget(WAKER),
        work: waker::run,
        worker: Some(budget(KEYS)),
        stack: keys::STACK,
    };
    worker::run_beside(start, "display-svg", share, beside, keys::run)
}

aspis_rt::entry!(main, panic = aspis_driver::process::last_words);
