// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shell that runs in a pad of dm's (C87, step dm 5; ADR 0105, proposed).
//! All that can be tested on the host is `aspis-shell`'s: what each thread
//! decides, and the commands.
//!
//! The process manager starts it. In two tables of the boot test, `shell` and
//! `shell-node`, it is an entry, and the root server does.
//!
//! | Thread | Waits for | Does |
//! |---|---|---|
//! | [`first`], a worker of the main thread's | its bell, and the questions of who started it | takes lines from dm, sees a STOP, ends a line that doesn't end |
//! | [`second`] | its bell | runs one line after another, and completes |
//! | main, as dm's [waker](aspis_driver::waker) | dm's eventcount | rings the bell of the first |
//!
//! The first can't be the main thread: a process may bind no eventcount to that
//! one (`aspis_driver::worker`). And it can't have dm's bound to it, since the
//! second one has to wake it too.
//!
//! **No wait is without an end:**
//!
//! | Who waits | For | What ends it |
//! |---|---|---|
//! | first | its bell, or a question of who started it | It has nothing else to do. While a line runs it looks again after 2 s, or as the line's time ends |
//! | first | dm | The answer, dm's end, or 2 s |
//! | second | its bell | It has nothing else to do |
//! | second | a manager, a pause, a person | `aspis_shell::hands` has the table |
//! | main | dm's eventcount | The count, dm's end, or 1 s |
//!
//! **It ends when its pad does,** and when a line can't be ended. The root
//! server then starts the next run, which waits for a pad.
//!
//! **It has no right of its own:** one grant on dm, the log, and nothing else.
//! What was typed is in no line of the log, and freed memory is cleared.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value.
#![allow(clippy::result_large_err)]

extern crate alloc;

mod first;
#[cfg(aspis_test_build)]
mod seam;
mod second;
mod shared;
#[cfg(aspis_test_build)]
mod spoiled;

use aspis_driver::waker;
use aspis_driver::worker::{self, Beside, Budget, Share};
use aspis_rt::start::Start;
use aspis_shell::shares::{self, CORE, FIRST, PERIOD_US, WAKER, WHOLE_US};

/// A share as the root server gives it.
const fn budget(share: shares::Share) -> Budget {
    Budget {
        budget_us: share.budget_us as u64,
        period_us: share.period_us as u64,
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    let share = Share {
        core: CORE,
        whole: Budget {
            budget_us: WHOLE_US.into(),
            period_us: PERIOD_US.into(),
        },
        priority: FIRST.priority,
    };
    let beside = Beside {
        budget: budget(WAKER),
        work: waker::run,
        worker: Some(budget(FIRST)),
        stack: first::STACK,
    };
    worker::run_beside(start, "shell", share, beside, first::run)
}

aspis_rt::entry!(main, panic = aspis_driver::process::last_words);
