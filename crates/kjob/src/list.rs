// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Listing a job's threads and children (ADR 0058, rule 9; kernel
//! specification, "Job capabilities", K41).
//!
//! A listing has C15's shape: a cursor, a bounded number of visits per
//! call, and 0 at the end. The cursor is a join number, a count each job
//! keeps for its threads and one for its children, that only grows, so a
//! cursor survives removals; it is a position, not an object ID (ADR 0050,
//! rule 1). A call names a descendant of the capability's job by a path of
//! join numbers ([`crate::tree::resolve`]), so one job capability lists
//! every thread of its subtree, with the walk in user space, and no child's
//! capability is needed. Children are described here, as threads are.
//!
//! The kernel writes the descriptions into the caller's IPC buffer and,
//! with the write right, yields capabilities too (K41): each thread's as a
//! sibling before the thread's anchor (`kcap::ops::list_thread`), skipping
//! a thread whose anchor is gone or holds its zombie; and each listed
//! child's job capability as a sibling before the child's anchor, with the
//! listing capability's rights masked by the anchor's
//! (`kcap::ops::list_job`), on the project owner's decision of 2026-12-01.

use kcap::slot::Mem;

use crate::accounts::{self, Accounts};
use crate::object::{self, *};
use crate::tree::{self, Which};
use crate::{Job, NIL};

/// Visits `job`'s threads from join number `cursor` on, calling `f` with
/// each thread and its join number, for at most `max` of them. Returns the
/// next cursor, or 0 when no thread is left.
pub fn threads<M: Mem>(m: &M, job: Job, cursor: u64, max: u64, f: impl FnMut(u64, u64)) -> u64 {
    walk(m, job, Which::Threads, cursor, max, f)
}

/// A child, as a listing describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Child {
    pub job: Job,
    pub join: u64,
    pub depth: u64,
    pub flags: u64,
    pub accounts: Accounts,
}

/// Visits `job`'s children from join number `cursor` on, calling `f` with
/// each one's description, for at most `max` of them. Returns the next
/// cursor, or 0 when no child is left.
pub fn children<M: Mem>(m: &M, job: Job, cursor: u64, max: u64, mut f: impl FnMut(Child)) -> u64 {
    walk(m, job, Which::Children, cursor, max, |n, join| {
        let c = Job(n);
        f(Child {
            job: c,
            join,
            depth: object::get(m, c, DEPTH),
            flags: object::flags(m, c),
            accounts: accounts::accounts(m, c),
        })
    })
}

fn walk<M: Mem>(
    m: &M,
    job: Job,
    w: Which,
    cursor: u64,
    max: u64,
    mut f: impl FnMut(u64, u64),
) -> u64 {
    let mut n = tree::lower_bound(m, job, w, cursor);
    let mut done = 0;
    while n != NIL {
        let join = tree::key(m, w, n);
        if done == max {
            return join;
        }
        f(n, join);
        done += 1;
        n = tree::next(m, w, n);
    }
    0
}
