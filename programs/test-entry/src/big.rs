// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reserves many pages, starts while `greedy` holds what there is to
//! borrow, and still gets all of them. Its limit is its reservation, so none
//! of them is borrowed.

use crate::{Process, stay, touch};

/// `OBJECT`: the pages it touches: its reservation, less what its spawn and
/// the kernel's records take.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let all = p.number("OBJECT");
    let there = p.pages(all);
    touch(&there, 0..all);
    say!(p, "has all of its {all} pages");
    p.ready();
    stay()
}
