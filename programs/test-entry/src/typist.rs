// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! Types at the boot monitor, as the driver of a second console does: something
//! that is no command, then more lines at once than the page keeps, and at last
//! `reboot`. The root server's lines say what came of each.

use aspis_boot::typed::{self, SLOTS};
use aspis_rt::time;

use crate::Process;

aspis_boot::typed_page! {
    /// The page that the monitor reads.
    Monitor
}

/// Longer than the monitor takes to look and to answer, on a slow machine too.
const PAUSE_NS: u64 = 5_000_000_000;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let page = p.named("typed");
    let monitor = Monitor(p.map(page, 1));
    p.ready();
    let types = |line: &str| assert!(typed::put(&monitor, line.as_bytes()), "{line}");
    let pause = || {
        let _ = time::sleep(PAUSE_NS);
    };
    pause();
    types("halt");
    pause();
    for _ in 0..2 * SLOTS {
        types("");
    }
    types("stop last-of-many");
    pause();
    types("reboot");
    loop {
        pause();
    }
}
