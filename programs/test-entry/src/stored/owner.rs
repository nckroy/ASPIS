// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Another manager, which knows the ID of an object of [`super::worker`]'s.
//! For it there is no such object, and none that it could create.

use super::{Said, Stored, basic, id, must, refused};
use crate::Process;

/// The round of its own object.
const ROUND: u32 = 77;

/// `OTHER`: the other manager's role.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let other = id(p.number("OTHER") as u32, basic::OBJECT);
    let mut s = Stored::new(p, basic::PAGES);
    let none = Said::NoSuchObject;
    refused(s.open(other, 0), none, "open another's object");
    refused(s.open_read_only(other), none, "read another's object");
    refused(s.resize(other, 0), none, "resize another's object");
    refused(s.delete(other), none, "delete another's object");
    refused(s.revert(other), none, "revert another's object");
    let r = s.try_commit(&[other], crate::limit().deadline());
    refused(r, none, "commit another's object");
    let r = s.has_attribute(other, 0x100, &[]);
    refused(r, none, "an attribute of another's object");
    refused(
        s.create(other, 0, 0),
        Said::Exists,
        "create another's object",
    );

    basic::write(&mut s, ROUND);
    say!(p, "another manager's objects aren't there for it");
    p.ready();
    loop {
        s.next_run();
        basic::find(&mut s, ROUND);
        must(s.is_there(), "the next run answers");
        refused(s.open(other, 0), none, "open another's object, later");
        say!(p, "found its object after the restart");
    }
}
