// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Stored directories beside another manager of the store that takes all of
//! its room, and then all of its time (C23b; ADR 0078, rule 11). This client
//! is that manager, and also changes names. `kept` runs beside it at the end.
//!
//! 1. **No room.** An object of its own reserves the rest of the volume. Of
//!    that nothing is written. A new directory and an entry for which a
//!    directory has to grow are refused with `directory_full`. A removal
//!    works, and so does an entry in its place, since a page that is there has
//!    room for its next version. Once the object is gone, what was refused
//!    works.
//! 2. **No time.** It writes a large object, waits until `kept` makes its
//!    changes, and commits. The change that comes in the middle waits for that
//!    commit, and is made.

use super::kept::{AGAIN_MS, Names, TRIES};
use super::script::Path;
use super::{Came, Dir, link, make_directory, unlink};
use crate::stored::{Said, Stored, must, refused};
use crate::waits::now_us;
use crate::{PAGE, Process, sleep_ms, stay};

pub const DIRECTORY: &[u8] = b"full";
const ANOTHER: &[u8] = b"another";
/// What fills the first page of a directory, and the entry after them.
const ENTRIES: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];
const MORE: &[u8] = b"e";
const OBJECT: [u8; 32] = [0x55; 32];
/// The first change of `kept`.
const KEPT: &[u8] = b"last";

/// Its two objects at the store.
const ROOM: u32 = 1;
const LARGE: u32 = 2;
/// The most pages that [`ROOM`] may get, a power of two: 128 MiB, which is
/// more than the volume has.
const MOST: u32 = 15;

/// Reserves all that is left, to the last page. How many pages that is.
fn fill(s: &mut Stored<'_>) -> u64 {
    let id = s.id(ROOM);
    let o = must(s.create(id, 0, 0), "create");
    s.close(o);
    let mut pages = 0;
    for bit in (0..MOST).rev() {
        let more = pages + (1 << bit);
        match s.resize(id, more * PAGE) {
            Ok(()) => pages = more,
            Err(e) => assert_eq!(e.said, Said::NoSpace, "{more} pages"),
        }
    }
    refused(s.resize(id, (pages + 1) * PAGE), Said::NoSpace, "one more");
    pages
}

/// The two changes that need room: a new object, and another page.
fn grow(names: &mut Names<'_>, dir: &mut Dir<'_>) -> [Came; 2] {
    [
        make_directory(&mut names.root, ANOTHER),
        link(dir, MORE, OBJECT),
    ]
}

fn no_room(p: &Process<'_, '_>, s: &mut Stored<'_>, names: &mut Names<'_>) {
    assert_eq!(make_directory(&mut names.root, DIRECTORY), Ok(()));
    let mut dir = match Path::new(&[DIRECTORY]).map(|d| names.open(&d)) {
        Some(Ok(d)) => d,
        other => panic!("its directory: {other:?}"),
    };
    for name in ENTRIES {
        assert_eq!(link(&mut dir, name, OBJECT), Ok(()));
    }
    let pages = fill(s);
    say!(p, "took the rest of the volume, {pages} pages");
    let full = Err("directory_full");
    assert_eq!(grow(names, &mut dir), [full; 2]);
    assert_eq!(unlink(&mut dir, b"a", false), Ok(()));
    assert_eq!(link(&mut dir, b"a", OBJECT), Ok(()));
    assert_eq!(grow(names, &mut dir), [full; 2], "again");
    say!(p, "no directory grows, and a removal works");
    // Nobody committed it, so it is gone.
    must(s.revert(s.id(ROOM)), "revert");
    assert_eq!(grow(names, &mut dir), [Ok(()); 2]);
    assert_eq!(unlink(&mut names.root, ANOTHER, true), Ok(()));
    say!(p, "with the room back, both work");
}

/// Waits until `kept` has made its first change.
fn wait_for_kept(names: &mut Names<'_>) {
    let Some(path) = Path::new(&[KEPT]) else {
        return;
    };
    for _ in 0..TRIES {
        if names.finds(&path) {
            return;
        }
        sleep_ms(AGAIN_MS);
    }
    panic!("kept doesn't come");
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let pages = p.number("pages");
    let mut s = Stored::new(p, pages);
    let mut names = Names::new(p);
    no_room(p, &mut s, &mut names);

    let id = s.id(LARGE);
    let o = must(s.create(id, pages * PAGE, 0), "create");
    s.fill(&o, 0..pages, 1);
    say!(p, "wrote {pages} pages");
    p.ready();
    wait_for_kept(&mut names);
    say!(p, "commits them");
    let began = now_us();
    s.commit(&[id]);
    say!(p, "committed in {} ms", (now_us() - began) / 1_000);
    stay()
}
