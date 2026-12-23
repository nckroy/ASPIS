// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A change and a deletion that are taken back, and a deletion that is
//! committed.

use super::{Said, Stored, must, refused};
use crate::PAGE;

const OBJECT: u32 = 3;

pub fn run(s: &mut Stored<'_>) {
    let id = s.id(OBJECT);
    let o = must(s.create(id, PAGE, 2 * PAGE), "create");
    s.fill(&o, 0..1, 1);
    s.commit(&[id]);
    // Octets and a size.
    s.fill(&o, 0..1, 2);
    must(s.resize(id, 2 * PAGE), "resize");
    must(s.revert(id), "revert a change");
    s.forget(o);
    as_committed(s);

    must(s.delete(id), "delete");
    refused(s.open(id, 0), Said::NoSuchObject, "open a deleted object");
    refused(
        s.create(id, 0, 0),
        Said::Exists,
        "create one that is deleted",
    );
    must(s.revert(id), "revert the deletion");
    as_committed(s);

    must(s.delete(id), "delete for good");
    s.commit(&[id]);
    refused(s.open(id, 0), Said::NoSuchObject, "open what is gone");
    // The ID is free, and one that was never committed goes with a revert.
    let o = must(s.create(id, PAGE, 0), "create it anew");
    must(s.revert(id), "revert the creation");
    s.forget(o);
    refused(s.open(id, 0), Said::NoSuchObject, "open what never was");
}

fn as_committed(s: &mut Stored<'_>) {
    let o = must(s.open(s.id(OBJECT), 0), "open after a revert");
    assert_eq!(o.size, PAGE, "the size");
    s.check(&o, 0..1, 1);
    s.close(o);
}
