// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Share records: a frame that snapshot clones share (ADR 0057, rule 4;
//! kernel specification, "Copy-on-write clones", K47).
//!
//! Sharing is flat. A snapshot clone copies its source's entries for the
//! range: each page the source owns becomes shared, through one share
//! record, which both sides' index entries point to ([`Entry::Shared`]),
//! and each page the source already shares gains one more sharer. So no
//! lookup passes more than one level, nothing merges, and no chain needs a
//! bound.
//!
//! **The record** (32 bytes, a slab record of class [`Class::C32`]):
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0x00 | 8 | The frame |
//! | 0x08 | 8 | The count of objects whose entries point here |
//! | 0x10 | 8 | The job the frame is charged to: the job of the object that made the page |
//! | 0x18 | 8 | Spare |
//!
//! **Who pays.** The record is charged to the job its frame is charged to,
//! the one it names, so the two are freed together, when the count reaches
//! 0. That job made the page, and by ADR 0057, rule 4 every sharer belongs
//! to it or to a descendant of it, so it outlives every sharer: ending a
//! sharer's job never leaves a record of that job under another job's
//! entries, and no writer spends another job's memory.
//!
//! **Releasing a share** ([`release`]): the count falls by one; at 0 the frame
//! and the record go back to their job. Every sharer clears its own page
//! table entries for the page before it drops its share, so no entry maps
//! a frame that is freed (kernel specification, "Copy-on-write clones").
//!
//! [`Entry::Shared`]: crate::index::Entry::Shared

use crate::job::{self, Class};
use crate::store::Records;
use crate::{Job, PhysWords, Share, slab};

const S_FRAME: u64 = 0x00;
const S_COUNT: u64 = 0x08;
const S_JOB: u64 = 0x10;

/// A share record, read whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareRec {
    pub frame: u64,
    pub count: u64,
    pub job: Job,
}

/// The record `sh`.
pub fn read<M: PhysWords>(mem: &M, sh: Share) -> ShareRec {
    debug_assert!(sh.0.is_multiple_of(32), "a share record at {:#x}", sh.0);
    ShareRec {
        frame: mem.read(sh.0 + S_FRAME),
        count: mem.read(sh.0 + S_COUNT),
        job: Job(mem.read(sh.0 + S_JOB)),
    }
}

fn set_count<M: PhysWords>(mem: &mut M, sh: Share, n: u64) {
    mem.write(sh.0 + S_COUNT, n);
}

/// A new share record for `frame`, charged to `job`, the job the frame is
/// charged to, with `count` sharers; `None` if that job has no free memory
/// for it (K51).
pub fn make<S: Records>(s: &mut S, frame: u64, job: Job, count: u64) -> Option<Share> {
    let pa = slab::take(s, job, Class::C32)?;
    s.write(pa + S_FRAME, frame);
    s.write(pa + S_COUNT, count);
    s.write(pa + S_JOB, job.0);
    Some(Share(pa))
}

/// One more object's entry points at `sh`.
pub fn add<M: PhysWords>(mem: &mut M, sh: Share) {
    let n = read(mem, sh).count;
    set_count(mem, sh, n + 1);
}

/// One object's entry no longer points at `sh` (module docs): at count 0
/// the frame and the record go back to their job. The caller has cleared
/// that object's entries for the page.
pub fn release<S: Records>(s: &mut S, sh: Share) {
    let r = read(s, sh);
    if r.count > 1 {
        set_count(s, sh, r.count - 1);
        return;
    }
    job::give_frame(s, r.job, r.frame);
    slab::give(s, sh.0);
}

/// Whether an object of `job` whose entry is the last to point at `sh` may
/// take the frame back as its own, with no copy (K47): the frame must be
/// charged to the object's own job, so the object owns what its job pays
/// for.
pub fn may_take_back<M: PhysWords>(mem: &M, sh: Share, job: Job) -> bool {
    let r = read(mem, sh);
    r.count == 1 && r.job == job
}

/// Frees `sh`, whose last sharer takes its frame back as its own
/// ([`may_take_back`]): the frame stays charged to the same job. Returns
/// the frame.
pub fn take_back<S: Records>(s: &mut S, sh: Share) -> u64 {
    let r = read(s, sh);
    slab::give(s, sh.0);
    r.frame
}
