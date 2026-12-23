// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! E: releases the badges of sessions that ended, one after another.
//!
//! That takes as long as a job made copies of them, and a hostile job may
//! make thousands. So nothing about memory waits for this thread, and C only
//! makes no new sessions once [`WAITING`] badges are left to it, and none for
//! a job that has as many there as [`BOUNDS`] says.

use aspis_rt::handoff::Handoff;
use aspis_session::{Bounds, Releaser, Ring, Rt};

use crate::calls::BADGES;

/// How many badges may wait: those of 16 jobs that end at once, with all
/// three that each may have.
pub const WAITING: usize = 48;
/// What the jobs may have of those.
pub const BOUNDS: Bounds = Bounds {
    // A job that opens and closes sessions as fast as it may, and copies each
    // tens of thousands of times, can be faster than E. It waits as it is told,
    // so it is never cut off, and without this it alone would fill all the
    // places.
    // It has three at most now: one waits as it gets its third, and then it
    // closes two.
    each: 2,
    // For the sessions that C makes for a row whose job has ended, without
    // which the row can have no other job.
    own: 16,
};

/// The badges on their way from C.
pub static RING: Ring<{ BADGES + WAITING }> = Ring::new();

/// E's half of the ring, from W.
pub static START: Handoff<Releaser<'static>> = Handoff::new();

pub const STACK: u64 = 64 << 10;

pub extern "C" fn entry(_: u64) -> ! {
    let (Some(mut releaser), Some(kernel)) = (START.take(), Rt::new()) else {
        panic!("the release thread starts with nothing");
    };
    // It returns only when its eventcount is gone.
    let why = releaser.run(&kernel, None);
    panic!("the release thread stopped: {why:?}");
}
