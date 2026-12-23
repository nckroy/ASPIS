// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a client of the fault runs says of its work, which goes on for good:
//! at most one line in each second.

use core::fmt;

use aspis_driver::{Process, now_ms, say};

const EVERY_MS: u64 = 1_000;

/// The passes of the work that were right. The first is said at once.
#[derive(Default)]
pub struct Passes {
    done: u64,
    said_ms: Option<u64>,
}

impl Passes {
    /// Counts one more, and says what it showed. The script waits for "pass ".
    pub fn one(&mut self, p: &Process<'_, '_>, what: fmt::Arguments<'_>) {
        self.done += 1;
        let now = now_ms();
        if self.said_ms.is_none_or(|t| now - t >= EVERY_MS) {
            self.said_ms = Some(now);
            say!(p, "pass {}: {what}", self.done);
        }
    }
}
