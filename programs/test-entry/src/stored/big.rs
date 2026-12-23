// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A large object, written, committed and read again. It says how long each
//! took, which nothing judges.
//!
//! With more pages than the cache job may have, the memory server has the
//! storage server evict some, after it wrote them back.

use super::{Stored, must};
use crate::waits::now_us;
use crate::{PAGE, Process, stay};

const OBJECT: u32 = 5;

/// Writes and reads the object of so many pages, and deletes it.
pub fn write(p: &Process<'_, '_>, s: &mut Stored<'_>, pages: u64) {
    let id = s.id(OBJECT);
    let o = must(s.create(id, pages * PAGE, 0), "create");
    let began = now_us();
    s.fill(&o, 0..pages, 1);
    let written = now_us();
    let calls = s.commit(&[id]);
    let committed = now_us();
    s.check(&o, 0..pages, 1);
    let checked = now_us();
    // Now none of it is in memory.
    s.close(o);
    let o = must(s.open(id, 0), "open again");
    let opened = now_us();
    s.check(&o, 0..pages, 1);
    let read = now_us();
    let ms = |from: u64, to: u64| to.saturating_sub(from) / 1_000;
    say!(
        p,
        "{pages} pages: written in {} ms, committed in {} ms with {calls} calls, checked in {} ms, \
         read from the disk in {} ms",
        ms(began, written),
        ms(written, committed),
        ms(committed, checked),
        ms(opened, read)
    );
    s.close(o);
    must(s.delete(id), "delete");
    s.commit(&[id]);
}

/// `pages`: how many.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let pages = p.number("pages");
    let mut s = Stored::new(p, pages);
    write(p, &mut s, pages);
    p.ready();
    stay()
}
