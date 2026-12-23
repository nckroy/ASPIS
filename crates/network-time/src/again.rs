// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When a server that is gone is tried again.

use aspis_time::SECOND;

/// The first wait after a session was lost, in nanoseconds. Each is twice as
/// long as the one before, up to [`LONGEST_WAIT`].
pub const FIRST_WAIT: u64 = SECOND / 10;
/// The longest wait.
pub const LONGEST_WAIT: u64 = 10 * SECOND;
/// How long a session must have been good for the wait to be the first one
/// again. So a server that ends again and again isn't bound without end.
pub const BEHAVED: u64 = 10 * SECOND;

/// The waits for one server. All times are in nanoseconds.
#[derive(Debug)]
pub(crate) struct Again {
    wait: u64,
    due: u64,
    /// Since when there is a session.
    since: Option<u64>,
}

impl Again {
    /// The first try is due at once.
    pub(crate) fn new() -> Again {
        Again {
            wait: FIRST_WAIT,
            due: 0,
            since: None,
        }
    }

    /// When the next try is due, if there is no session.
    pub(crate) fn due(&self) -> u64 {
        self.due
    }

    pub(crate) fn bound(&mut self, now: u64) {
        self.since = Some(now);
    }

    /// The session is gone, or there was none to be had.
    pub(crate) fn lost(&mut self, now: u64) {
        let since = self.since.take();
        if since.is_some_and(|s| now.saturating_sub(s) >= BEHAVED) {
            self.wait = FIRST_WAIT;
        }
        self.due = now.saturating_add(self.wait);
        self.wait = self.wait.saturating_mul(2).min(LONGEST_WAIT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_waits_grow() {
        let mut again = Again::new();
        assert_eq!(again.due(), 0);
        let mut now = 0;
        let mut waits = [0; 9];
        for w in &mut waits {
            again.bound(now);
            // It is lost again before it has shown that it is good.
            now += BEHAVED - 1;
            again.lost(now);
            *w = (again.due() - now) / (SECOND / 10);
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 64, 100, 100]);
        again.bound(now);
        again.lost(now + BEHAVED);
        assert_eq!(again.due(), now + BEHAVED + FIRST_WAIT);
        // Without a session in between they grow all the same.
        again.lost(now + 2 * BEHAVED);
        assert_eq!(again.due(), now + 2 * BEHAVED + 2 * FIRST_WAIT);
    }
}
