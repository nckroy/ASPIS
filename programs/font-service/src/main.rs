// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The font service (C44a): it reads font files, and serves `aspis.font/1`. All
//! that can be tested on the host is `aspis-fonts`'.
//!
//! | Thread | Waits for | Does |
//! |---|---|---|
//! | [`answers`], a worker of the main thread's | its endpoint and its bell | answers every call, and takes the fonts that have passed their check |
//! | main, as [`checks`] | the first, which leaves it the files and then the jobs | checks one file after another, and loads those that people want |
//!
//! The first can't be the main thread: a process may bind no eventcount to that
//! one (`aspis_driver::worker`).
//!
//! **Every font file is hostile, the shipped ones too.** So this program has
//! nothing that is secret. Its grants are for its own objects in the node's store,
//! for random bits, and to read the font disk, and what it may tell whoever asks
//! are fonts. A node that keeps no fonts gives it no grant at all.
//!
//! **Files come from three places,** and none is made from when the system is
//! built:
//!
//! - the initial image (`aspis_fonts::shipped`), when the program starts;
//! - the font disk ([`drive`]), when an administrator loads one;
//! - the node's store ([`store`]), where that one is kept for the next start.
//!
//! **It is ready before it has a font.** Whoever asks hears that files are still
//! being checked, and what there is so far.
//!
//! **A file whose check ends the program** is refused by the next run
//! ([`aspis_fonts::loading`]), which knows it by a page that outlives the runs.
//! A shutdown comes to no check's end, and starts no other run.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value, as everywhere in ASPIS's programs.
#![allow(clippy::result_large_err)]

extern crate alloc;

mod answers;
mod checks;
mod drive;
mod store;

use aspis_driver::worker::{self, Beside, Budget, Share};
use aspis_fonts::shares::{ANSWERS_US, CHECKS_US, CORE, PERIOD_US, PRIORITY, WHOLE_US};
use aspis_rt::heap::crossing::{Crossing, Sizes, total};
use aspis_rt::heap::{Clearing, ThreadPointer};
use aspis_rt::start::Start;

/// The arenas, by their threads. What is known of a font that passed is made by
/// the one, and kept by the other.
const ANSWERS_ARENA: usize = 0;
const CHECKS_ARENA: usize = 1;
const ARENAS: usize = 2;

struct Arenas;

impl Sizes<ARENAS> for Arenas {
    /// The one that answers keeps up to 768 KiB of outlines, or one block of 656,
    /// and makes another meanwhile, whose list grows by doubling.
    ///
    /// The other one reads the files that people load, up to 16 MiB together, and
    /// one of 4 MiB that may replace another. The rest is for the holes that files
    /// leave. A check has a bit for each letter, and the pieces of one.
    const OCTETS: [usize; ARENAS] = [4 << 20, 28 << 20];
    /// Hardly any of it is used with the shipped fonts.
    const TOUCHED: [bool; ARENAS] = [false; ARENAS];
}

#[global_allocator]
static HEAP: Clearing<Crossing<ThreadPointer, Arenas, ARENAS, { total::<Arenas, ARENAS>() }>> =
    Clearing::new(Crossing::new());

const fn each_period(budget_us: u32) -> Budget {
    Budget {
        budget_us: budget_us as u64,
        period_us: PERIOD_US as u64,
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    let share = Share {
        core: CORE,
        whole: each_period(WHOLE_US),
        priority: PRIORITY,
    };
    let beside = Beside {
        budget: each_period(CHECKS_US),
        work: checks::run,
        worker: Some(each_period(ANSWERS_US)),
        stack: worker::STACK,
    };
    worker::run_beside(start, "fonts", share, beside, answers::run)
}

aspis_rt::entry!(main, panic = aspis_driver::process::last_words);
