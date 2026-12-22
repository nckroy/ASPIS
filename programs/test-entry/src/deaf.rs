// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A manager that is ready, and then answers nobody. The root server ends
//! it once a `mint` has waited its time.

use crate::server::{self, Known};
use crate::{Process, stay};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let known = Known::default();
    let mut server = server::start(p, "deaf", &[], &known);
    server::announce(p, &mut server);
    p.ready();
    stay()
}
