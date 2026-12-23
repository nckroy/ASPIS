// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One object: created, written, committed, closed, opened and read again.

use aspis_rt::kernel::Memory;
use aspis_rt::window::Rw;
use idl_rt::kernel::Slot;

use super::{Said, Stored, must};
use crate::{PAGE, Process};

/// Its object, and how many pages that has.
pub const OBJECT: u32 = 1;
pub const PAGES: u64 = 3;
/// An attribute of a manager's own.
const ROUND: u32 = 0x100;

/// Writes the object anew, for this round, commits it and finds it again. An
/// earlier round has made it.
pub fn write(s: &mut Stored<'_>, round: u32) {
    let id = s.id(OBJECT);
    let o = match s.create(id, PAGES * PAGE, 0) {
        Err(e) if e.said == Said::Exists => must(s.open(id, 0), "open"),
        r => must(r, "create"),
    };
    s.fill(&o, 0..PAGES, round);
    s.set_attribute(id, ROUND, &round.to_be_bytes());
    s.commit(&[id]);
    s.close(o);
    find(s, round);
}

/// Finds what [`write`] committed in that round.
pub fn find(s: &mut Stored<'_>, round: u32) {
    let id = s.id(OBJECT);
    let o = must(s.open(id, 0), "open again");
    assert_eq!(o.size, PAGES * PAGE, "the size");
    s.check(&o, 0..PAGES, round);
    let is = s.has_attribute(id, ROUND, &round.to_be_bytes());
    assert!(must(is, "attribute"), "the attribute isn't the round's");
    s.close(o);
}

/// Whoever opened it to read has a capability that can't write.
pub fn only_reads(p: &mut Process<'_, '_>, s: &mut Stored<'_>) {
    let o = must(s.open_read_only(s.id(OBJECT)), "open_read_only");
    let memory = Memory::from(Slot(o.memory.address));
    let mapped = Rw::map_in(p.addresses(1), memory, 0);
    assert!(mapped.is_err(), "it can be mapped to write");
    s.close(o);
}
