// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An object that shrinks and grows again: what it gains is zeros, whatever
//! was there and whatever its client wrote past the end.

use super::{Said, Stored, must, refused};
use crate::PAGE;

const OBJECT: u32 = 2;
const PAGES: u64 = 3;
/// Its size in between: a page, and a part of the next.
const SMALL: u64 = PAGE + 96;

pub fn run(s: &mut Stored<'_>) {
    let id = s.id(OBJECT);
    let o = must(s.create(id, PAGES * PAGE, PAGES * PAGE), "create");
    s.fill(&o, 0..PAGES, 1);
    // The words around the later end.
    s.with(&o, PAGES, |w| {
        for at in [SMALL - 8, SMALL, SMALL + 8] {
            assert!(w.write_word(at, u64::MAX));
        }
    });
    s.commit(&[id]);
    must(s.resize(id, SMALL), "shrink");
    // The rest of the last page can be written, and isn't kept.
    s.with(&o, 2, |w| {
        assert_eq!(w.read_word(SMALL - 8), Some(u64::MAX));
        for at in [SMALL, SMALL + 8, 2 * PAGE - 8] {
            assert!(w.write_word(at, 0x7777));
        }
    });
    must(s.resize(id, PAGES * PAGE), "grow");
    gained(s, &o);
    let maximum = PAGES * PAGE;
    let more = s.resize(id, maximum + 1);
    refused(
        more,
        Said::OverMaximum { maximum },
        "a size past the memory",
    );
    s.commit(&[id]);
    gained(s, &o);
    s.close(o);
    let o = must(s.open(id, 0), "open again");
    gained(s, &o);
    s.close(o);
}

/// What was there is there, and what was gained is zeros.
fn gained(s: &mut Stored<'_>, o: &super::Opened<'_>) {
    s.check(o, 0..1, 1);
    s.with(o, PAGES, |w| {
        assert_eq!(w.read_word(SMALL - 8), Some(u64::MAX), "the last word");
        for at in (SMALL..PAGES * PAGE).step_by(8) {
            assert_eq!(w.read_word(at), Some(0), "the word at {at}");
        }
    });
}
