// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Starts when `greedy` has all there is.

use super::take_the_floor;
use crate::lent::Session;
use crate::{Process, stay};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let session = Session::of(p);
    take_the_floor(p, session);
    p.ready();
    stay()
}
