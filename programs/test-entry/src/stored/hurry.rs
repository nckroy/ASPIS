// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client in a hurry (ADR 0077): it commits, and gives up while the server
//! is at it. The commit isn't cut short, and the volume goes on for
//! everybody.

use idl_rt::error::Outcome;

use super::{Stored, must};
use crate::{PAGE, Process, sleep_ms};

const OBJECT: u32 = 4;
/// The pages that it changes for each commit, in the first round, and in
/// the last.
const PAGES: u64 = 128;
const ROUNDS: u32 = 3;
const MOST: u64 = PAGES << (ROUNDS - 1);
/// How long it waits for each commit. With the shortest alone, the server
/// would mostly refuse the call before it begins.
const WAITS_MS: [u64; 4] = [1, 20, 100, 300];

/// The most pages it maps.
pub const MAPS: u64 = MOST;

pub fn run(p: &Process<'_, '_>, s: &mut Stored<'_>) {
    let id = s.id(OBJECT);
    let o = must(s.create(id, MOST * PAGE, 0), "create");
    s.commit(&[id]);
    let mut left = 0;
    let mut round = 0;
    for n in 0..ROUNDS {
        for ms in WAITS_MS {
            round += 1;
            s.fill(&o, 0..PAGES << n, round);
            let until = match aspis_rt::time::Deadline::after(ms * 1_000_000) {
                Ok(d) => idl_rt::channel::Deadline::At(d.counts()),
                Err(e) => panic!("no clock: {e:?}"),
            };
            if let Err(e) = s.try_commit(&[id], until) {
                left += u32::from(e.outcome == Outcome::Indeterminate);
                say!(p, "after {ms} ms: {:?}", e.outcome);
            }
            // It takes a change all the same.
            must(s.is_there(), "the server answers");
            s.set_attribute(id, 0x100, &round.to_be_bytes());
            sleep_ms(10);
        }
        if left > 0 {
            break;
        }
    }
    assert!(left > 0, "no commit was given up while it ran");
    s.fill(&o, 0..PAGES, round + 1);
    s.commit(&[id]);
    s.close(o);
    let o = must(s.open(id, 0), "open again");
    s.check(&o, 0..PAGES, round + 1);
    // Its space is for others.
    s.close(o);
    must(s.delete(id), "delete");
    s.commit(&[id]);
    say!(p, "{left} commits were given up, and the volume goes on");
}
