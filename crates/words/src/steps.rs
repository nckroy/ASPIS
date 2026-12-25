// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much work a line and a filter make, **counted and not timed:** how often
//! a reader looks at a character. For tests and the fuzz target `words-line`
//! alone: it needs `std`, so no program of ASPIS's can link it.

use core::cell::Cell;
use std::thread_local;

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]
mod tests;

thread_local! {
    static STEPS: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn count() {
    STEPS.with(|steps| steps.set(steps.get() + 1));
}

/// The steps since [`of`] began.
#[cfg(test)]
fn so_far() -> usize {
    STEPS.with(Cell::get)
}

/// The steps that `what` takes.
pub fn of<T>(what: impl FnOnce() -> T) -> usize {
    STEPS.with(|steps| steps.set(0));
    drop(what());
    STEPS.with(Cell::get)
}
