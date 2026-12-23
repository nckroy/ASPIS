// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Several objects at once: sixteen in one commit, and as many open as one
//! manager may have.

use idl_rt::channel::Deadline;

use super::{Said, Stored, basic, must, refused};
use crate::{PAGE, limit};

/// The first of its objects.
const FIRST: u32 = 0x100;
/// The most in one commit (`max_set`), and the most that a manager may have
/// open.
const MOST: usize = 16;
const ROUND: u32 = 5;

/// Leaves sixteen objects, all committed at once.
pub fn run(s: &mut Stored<'_>) {
    let ids: [_; MOST] = core::array::from_fn(|n| s.id(FIRST + n as u32));
    let open = ids.map(|id| {
        let o = must(s.create(id, PAGE, 0), "create one of the set");
        s.fill(&o, 0..1, ROUND);
        o
    });
    // One more is past what a request holds, whichever it is.
    let mut more = [s.id(basic::OBJECT); MOST + 1];
    more[..MOST].copy_from_slice(&ids);
    let r = s.try_commit(&more, limit().deadline());
    assert!(r.is_err(), "a commit of 17 objects works");
    assert_eq!(s.commit(&ids), 1, "a small commit took more than one call");
    // The seventeenth that is open at once, which there is.
    refused(s.open(more[MOST], 0), Said::TooManyOpen, "the 17th open");
    for o in open {
        s.close(o);
    }
    find(s);
    // Each close has made room for another.
    basic::find(s, 1);
    let none = s.try_commit(&[], Deadline::Inherit);
    assert!(none.is_err(), "a commit of nothing works");
}

/// Finds all of them.
pub fn find(s: &mut Stored<'_>) {
    for n in 0..MOST as u32 {
        let o = must(s.open(s.id(FIRST + n), 0), "open one of the set");
        s.check(&o, 0..1, ROUND);
        s.close(o);
    }
}
