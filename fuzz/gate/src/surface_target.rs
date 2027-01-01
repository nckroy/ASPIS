// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of Display SVG's surfaces (C45a, step D1; ADR 0068, rules 1, 4
//! and 5), `surface-batch`, over `aspis-display-svg`: batches of a document's
//! operations, keys, clicks and the window manager's calls, in any order, with
//! both halves of the server and the messages between them.
//!
//! An input is a script. Each choice that a step has takes one octet, or four
//! if it has more than 256 answers, and is 0 once the script is over. The first
//! octet of a step says what happens, by its value modulo 100:
//!
//! | From | Step |
//! |---|---|
//! | 0 | A key, or many |
//! | 33 | The attention key, and what is typed right behind it |
//! | 36 | What a window manager does next that wants its screen open |
//! | 44 | The pointer |
//! | 50 | The window manager: lock, reserved keys, sizes, the focus |
//! | 54 | A surface is made, and from 60 one is closed |
//! | 63 | A client's honest batch, and from 74 a text to measure |
//! | 76 | A stream is opened, and from 79 one is read |
//! | 88 | The window manager or a client ends |
//! | 90 | **A batch of any octets,** good operations with one octet changed, or large texts |
//! | 96 | A text cursor, and from 98 nothing |
//!
//! After it come up to three things that happen between the halves.
//!
//! The model that judges them is the crate's own tests' (`tests/run`), included
//! by path. It takes nothing from the crate: a second reader says what each
//! batch must do, and lists that grow say what each holder sees. So the
//! documents are the tests' too, and the pictures have no pixels: real
//! documents have a target of their own, `svg-operations`, and the crate's
//! `tests/screen.rs` has both.

use crate::KIB;

/// The crate's tests' halves with a window manager, and the model beside them.
#[allow(clippy::duplicate_mod)]
#[path = "../../../crates/display-svg/tests/common/mod.rs"]
mod common;
#[allow(clippy::duplicate_mod)]
#[path = "../../../crates/display-svg/tests/run/mod.rs"]
mod run;

use common::Rng;
pub use common::Told;
use run::Run;
pub use run::{Lie, SEEN as SURFACE_KINDS};

/// The longest input. No batch that a script spells out is long: the longest
/// ones are tested in the crate.
pub const SURFACE_MAX: usize = 2 * KIB;
/// Most steps, for the octets that say little.
const STEPS: usize = 1_000;
/// After so many steps all that is on its way arrives.
const REST: usize = 50;
/// Turns of the studio for that, in a whole script. A document may cost a
/// thousand to draw.
const TURNS: u32 = 1_500;

/// Runs a script, and returns what happened in it. `lie` is told to a reader of
/// events in place of what the crate says (`tests/oracles.rs`).
pub fn judge(script: &[u8], lie: Option<Lie>) -> Vec<&'static str> {
    let script = &script[..script.len().min(SURFACE_MAX)];
    let run = play(Rng::script(script), STEPS, lie);
    run.seen().keys().copied().collect()
}

fn play(rng: Rng, steps: usize, lie: Option<Lie>) -> Run {
    let mut run = Run::new(rng, Some(TURNS));
    run.lie = lie;
    for step in 1..=steps {
        if run.is_over() {
            break;
        }
        run.step();
        if step % REST == 0 {
            run.rest();
        }
    }
    run.rest();
    run
}

/// `surface-batch`'s entry.
pub fn surface(script: &[u8]) {
    judge(script, None);
}

/// The kinds that a script reaches.
pub fn surface_kinds(script: &[u8]) -> Vec<&'static str> {
    judge(script, None)
}

/// Each step's octet, with those that count more often.
const ALL: &[u8] = &[
    0, 0, 0, 30, 33, 36, 36, 36, 44, 50, 54, 54, 60, 63, 63, 74, 76, 79, 79, 88, 89, 90, 90, 96,
];
/// The way to an open screen, over and over, and what is typed meanwhile.
const ENTRIES: &[u8] = &[0, 33, 36, 36, 36, 36, 36, 54, 76, 79];
/// One key at a time, and who reads them.
const TYPING: &[u8] = &[0, 0, 0, 0, 36, 36, 50, 76, 79, 96];
/// Clients, and what they draw.
const BATCHES: &[u8] = &[36, 36, 54, 63, 74, 90, 90, 90];
/// Readers who don't keep up.
const FLOODS: &[u8] = &[30, 36, 36, 36, 44, 76, 79];
/// A pointer over surfaces that come and go.
const CLICKS: &[u8] = &[36, 36, 36, 44, 44, 54, 60, 76, 79, 96];
/// Windows that are clicked while the screen is open, so that one without the
/// focus is.
const WINDOWS: &[u8] = &[0, 33, 36, 36, 36, 36, 36, 44, 44, 44, 54, 76, 79];
/// Everybody ends, over and over.
const ENDS: &[u8] = &[0, 36, 36, 36, 54, 60, 76, 79, 79, 88, 89];
/// Keys that are held while the input side loses some, in windows and in the pad.
const LOSSES: &[u8] = &[0, 0, 0, 33, 36, 36, 36, 36, 50, 54, 76, 79, 98];
/// A pad that has the keys, with clicks among the letters.
const PADS: &[u8] = &[0, 0, 0, 0, 36, 36, 44, 44, 44, 44, 76, 79, 98];
/// Somebody types and moves the focus while clients change what they show all of
/// the time, as with text that scrolls.
const SCROLLS: &[u8] = &[0, 36, 36, 50, 54, 63, 63, 63, 63, 63, 79, 96];

/// Surfaces that end faster than their places are free.
const CROWD: &[u8] = &[36, 54, 54, 54, 54, 60, 89, 89, 89, 76, 79];

/// `surface-batch`'s generated seeds: scripts of so many steps of some kinds,
/// and the shortest and longest inputs.
pub fn surface_seeds() -> Vec<(String, Vec<u8>)> {
    let mut seeds = vec![
        ("nothing".into(), vec![]),
        ("zeros".into(), vec![0; SURFACE_MAX]),
    ];
    for (name, steps, long, count) in [
        ("all", ALL, 200, 6),
        ("entries", ENTRIES, 100, 2),
        ("typing", TYPING, 200, 4),
        ("batches", BATCHES, 120, 4),
        ("floods", FLOODS, 30, 2),
        ("clicks", CLICKS, 200, 4),
        ("windows", WINDOWS, 200, 2),
        ("ends", ENDS, 100, 3),
        ("losses", LOSSES, 100, 2),
        ("crowd", CROWD, 150, 1),
        ("scrolls", SCROLLS, 200, 2),
        ("pads", PADS, 150, 3),
    ] {
        for seed in 0..count {
            let record = Rng::Record {
                seed,
                steps,
                script: vec![],
            };
            let script = play(record, long, None).script();
            let mut script = script.expect("it was written");
            script.truncate(SURFACE_MAX);
            seeds.push((format!("{name}-{seed}"), script));
        }
    }
    seeds
}
