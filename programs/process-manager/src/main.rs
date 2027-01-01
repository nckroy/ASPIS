// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process manager: it starts the shells of whoever is logged in, and ends all
//! of them with the logout (ADR 0113, proposed). What it decides is
//! `aspis-process-manager`'s, which is tested on the host. Here it has the kernel,
//! dm and its programs.
//!
//! | Thread | Waits for | Does |
//! |---|---|---|
//! | [`first`], a worker of the main thread's | its bell, and calls of the programs, the node manager and the root server | everything but the two below |
//! | [`second`] | its bell | ends jobs, which clears their memory on its time |
//! | [`faults`] | the kernel's messages about the programs | hands each to the first, and answers it after that |
//! | main, as dm's [waker](aspis_driver::waker) | dm's eventcount | rings the bell of the first |
//!
//! `aspis_process_manager::shares` has what each gets of the core.
//!
//! **No wait is without an end:**
//!
//! | Who waits | For | What ends it |
//! |---|---|---|
//! | first | its bell, or a call | It has nothing else to do, or the next thing is due |
//! | first | dm | The answer, dm's end, or 2 s ([`dm`]) |
//! | first | a program | The answer, or 150 ms |
//! | first | the entropy service | The answer, or 1 s |
//! | second | its bell | It has nothing else to do |
//! | faults | a program's end | It has nothing else to do |
//! | faults | the first | The first ends each turn |
//!
//! **If this process ends, nothing of its programs is left:** they are in a job that
//! the root server made for this run, and it ends that one too. The pads are dm's,
//! and keep their text.
//!
//! What people type goes through its programs, so its log has fixed words and
//! numbers alone, and nobody may debug it.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

mod dm;
mod faults;
mod first;
#[cfg(aspis_test_build)]
mod held;
mod jobs;
mod outside;
mod second;
mod service;
mod threads;

use aspis_driver::waker;
use aspis_driver::worker::{self, Beside, Budget, Share};
use aspis_process_manager::shares::{self, CORE, FIRST, PERIOD_US, WAKER, WHOLE_US};
use aspis_rt::start::Start;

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
    worker::run_beside(start, "process-manager", share, beside, first::run)
}

aspis_rt::entry!(main, panic = aspis_driver::process::last_words);
