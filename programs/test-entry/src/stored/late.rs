// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that is started while the server is in a long commit. The root
//! server has the server mint its grant, and then this binds with it. Both
//! wait for the commit, and nobody takes the server for one that hangs.

use super::{Stored, must};
use crate::waits::now_us;
use crate::{Process, stay};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let began = now_us();
    let mut s = Stored::new(p, 1);
    must(s.is_there(), "the server answers");
    say!(p, "had an answer after {} ms", (now_us() - began) / 1_000);
    p.ready();
    stay()
}
