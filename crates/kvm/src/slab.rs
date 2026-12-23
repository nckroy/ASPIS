// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Small kernel records in per-job slab pages (kernel specification K02;
//! ADR 0047, rule 3, which lists this departure from seL4).
//!
//! seL4 makes every kernel object by retyping untyped memory, whose
//! watermark can't reuse a record freed inside a piece. C15's records that
//! no capability names, mapping records, page-index nodes, pending-page
//! records and share records, come from slab pages instead: a slab page is
//! one 4 KiB page from the responsible job's free memory ([`JobMem`]),
//! divided into records of one class ([`Class`]), with a free list, and it
//! goes back to the job the moment its last record is freed. So a job's
//! free memory never fragments below a page, a record costs no retype, and
//! every record is still charged to the job responsible (ADR 0048, rule 1).
//!
//! **The page.** Its first 64 bytes are its header:
//!
//! | Word | Field |
//! |---|---|
//! | 0 | The class's index plus 1: never 0 in a slab page |
//! | 1 | The records in use |
//! | 2 | The head of its free list: a freed record's address, 0 for none |
//! | 3, 4 | Its links in its job's list of partial pages of its class |
//! | 5 | Its job |
//! | 6 | The offset of the first record never used |
//!
//! Records start at the first offset after the header aligned to their
//! class, so each is aligned to its size: 126 records of 32 bytes from
//! offset 64, 31 of 128 from 128, 7 of 512 from 512. A record is taken
//! from the free list first, then from the never-used part, so taking a
//! page costs no pass over its records. A freed record's first word links
//! the free list; a record is zeroed when it is taken. A record finds its
//! page by rounding its address down to 4 KiB.
//!
//! Every take and give is a few words written: constant work under the
//! kernel lock (ADR 0052, rule 2). The pages are the job's free pages, a
//! count over the node's store from C16, behind [`JobMem`].

use crate::job::{Class, Use};
use crate::store::Records;
use crate::{Job, PAGE_SIZE, PhysWords};

/// The header's size: 64 bytes.
pub const HEADER: u64 = 64;

const W_CLASS: u64 = 0;
const W_USED: u64 = 8;
const W_FREE: u64 = 16;
const W_NEXT: u64 = 24;
const W_PREV: u64 = 32;
const W_JOB: u64 = 40;
const W_BUMP: u64 = 48;

/// The offset of a class's first record: past the header, aligned to the
/// record's size.
pub const fn first(class: Class) -> u64 {
    let size = class.bytes();
    if size > HEADER { size } else { HEADER }
}

/// The records of a class one slab page holds.
pub const fn capacity(class: Class) -> u64 {
    (PAGE_SIZE - first(class)) / class.bytes()
}

/// The slab page that holds the record at `pa`.
pub const fn page_of(pa: u64) -> u64 {
    pa & !(PAGE_SIZE - 1)
}

/// The slab page's header, read whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub class: Class,
    pub used: u64,
    pub free: u64,
    pub next: u64,
    pub prev: u64,
    pub job: Job,
    pub bump: u64,
}

/// The header of the slab page `page`, or `None` if it isn't one.
pub fn header<M: PhysWords>(mem: &M, page: u64) -> Option<Header> {
    let class = Class::from_index(mem.read(page + W_CLASS).checked_sub(1)?)?;
    Some(Header {
        class,
        used: mem.read(page + W_USED),
        free: mem.read(page + W_FREE),
        next: mem.read(page + W_NEXT),
        prev: mem.read(page + W_PREV),
        job: Job(mem.read(page + W_JOB)),
        bump: mem.read(page + W_BUMP),
    })
}

fn set_header<M: PhysWords>(mem: &mut M, page: u64, h: &Header) {
    mem.write(page + W_CLASS, h.class.index() as u64 + 1);
    mem.write(page + W_USED, h.used);
    mem.write(page + W_FREE, h.free);
    mem.write(page + W_NEXT, h.next);
    mem.write(page + W_PREV, h.prev);
    mem.write(page + W_JOB, h.job.0);
    mem.write(page + W_BUMP, h.bump);
}

/// Puts `page` at the head of its job's partial list.
fn push_partial<S: Records>(s: &mut S, page: u64, h: &mut Header) {
    let head = s.partial(h.job, h.class);
    h.next = head;
    h.prev = 0;
    if head != 0 {
        s.write(head + W_PREV, page);
    }
    s.set_partial(h.job, h.class, page);
}

/// Takes `page` out of its job's partial list.
fn unlink_partial<S: Records>(s: &mut S, h: &mut Header) {
    if h.prev == 0 {
        s.set_partial(h.job, h.class, h.next);
    } else {
        s.write(h.prev + W_NEXT, h.next);
    }
    if h.next != 0 {
        s.write(h.next + W_PREV, h.prev);
    }
    h.next = 0;
    h.prev = 0;
}

/// How many new slab pages `n` more records of `class` would take from the
/// job's free memory. It reads at most `n` headers, since each partial page
/// has room for one record at least.
pub fn pages_for<S: Records>(s: &S, job: Job, class: Class, n: u64) -> u64 {
    let mut left = n;
    let mut page = s.partial(job, class);
    while left != 0 && page != 0 {
        let Some(h) = header(s, page) else { break };
        left = left.saturating_sub(capacity(class) - h.used);
        page = h.next;
    }
    left.div_ceil(capacity(class))
}

/// A zeroed record of `class`, charged to `job`: from its first partial
/// slab page, or from a new slab page taken from its free memory. `None`
/// if it has no free memory: a memory fault on the fault path, "no
/// memory" on a call (K51).
pub fn take<S: Records>(s: &mut S, job: Job, class: Class) -> Option<u64> {
    let mut page = s.partial(job, class);
    let mut h = if page == 0 {
        page = s.take_page(job, Use::Slab)?;
        let mut h = Header {
            class,
            used: 0,
            free: 0,
            next: 0,
            prev: 0,
            job,
            bump: first(class),
        };
        push_partial(s, page, &mut h);
        h
    } else {
        header(s, page)?
    };
    let size = class.bytes();
    let rec = if h.free != 0 {
        let r = h.free;
        h.free = s.read(r);
        r
    } else {
        let r = page + h.bump;
        h.bump += size;
        r
    };
    h.used += 1;
    if h.used == capacity(class) {
        unlink_partial(s, &mut h);
    }
    set_header(s, page, &h);
    for off in (0..size).step_by(8) {
        s.write(rec + off, 0);
    }
    Some(rec)
}

/// Frees the record at `pa` into its slab page. A page whose last record
/// goes is returned to its job at once; a full page gets room, and joins
/// its job's partial list. Returns the job the record was charged to.
pub fn give<S: Records>(s: &mut S, pa: u64) -> Option<Job> {
    let page = page_of(pa);
    let mut h = header(s, page)?;
    debug_assert!(pa >= page + first(h.class) && (pa - page).is_multiple_of(h.class.bytes()));
    debug_assert!(h.used > 0, "a record freed twice, or never taken");
    let was_full = h.used == capacity(h.class);
    h.used = h.used.saturating_sub(1);
    if h.used == 0 {
        if !was_full {
            unlink_partial(s, &mut h);
        }
        // Back to the job, which zeroes it: the header goes with it.
        s.give_page(h.job, Use::Slab, page);
        return Some(h.job);
    }
    s.write(pa, h.free);
    h.free = pa;
    if was_full {
        push_partial(s, page, &mut h);
    }
    set_header(s, page, &h);
    Some(h.job)
}
