// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How often each writer may send a set. It is kept in memory alone, so a
//! start forgets it. The numbers are Claude's defaults (13 of C30a's notes).

use crate::world::{SECOND, Time};

/// How many sets there may be at once, and how long until there is one more.
#[derive(Clone, Copy, Debug)]
pub struct Rate {
    /// At once.
    pub burst: u32,
    /// In nanoseconds.
    pub every: u64,
}

/// Any set.
pub const USUAL: Rate = Rate {
    burst: 64,
    every: 30 * SECOND,
};
/// Sets of nothing but revocations and deletions, which have a count of their
/// own, so that a writer that has used up the other can still revoke.
pub const CUTTING: Rate = Rate {
    burst: 256,
    every: 5 * SECOND,
};
/// Most clients whose counts are kept.
const CLIENTS: usize = 16;

#[derive(Clone, Copy, Debug)]
struct Count {
    left: u32,
    /// Since when `left` stands.
    since: Time,
}

impl Count {
    fn now(self, rate: &Rate, now: Time) -> Self {
        let more = now.since(self.since) / rate.every;
        let missing = u64::from(rate.burst.saturating_sub(self.left));
        if more >= missing {
            return Self {
                left: rate.burst,
                since: now,
            };
        }
        Self {
            // Less than `missing`, which is a u32.
            left: self.left + more as u32,
            since: self.since.after(more * rate.every),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Client {
    id: u32,
    usual: Count,
    cutting: Count,
}

impl Client {
    fn now(self, now: Time) -> Self {
        Self {
            id: self.id,
            usual: self.usual.now(&USUAL, now),
            cutting: self.cutting.now(&CUTTING, now),
        }
    }

    const fn is_new(&self) -> bool {
        self.usual.left == USUAL.burst && self.cutting.left == CUTTING.burst
    }
}

/// The counts of the clients that have sent sets lately.
#[derive(Clone, Default, Debug)]
pub(crate) struct Rates([Option<Client>; CLIENTS]);

impl Rates {
    /// Whether the client may send a set now. If so, it is counted.
    pub fn take(&mut self, id: u32, cutting: bool, now: Time) -> bool {
        self.count(id, cutting, now, |count| {
            let left = count.left.checked_sub(1);
            count.left = left.unwrap_or(0);
            left.is_some()
        })
    }

    /// The set wasn't looked at to its end, for no fault of the client's.
    pub fn give_back(&mut self, id: u32, cutting: bool, now: Time) {
        self.count(id, cutting, now, |count| {
            count.left += 1;
            true
        });
    }

    fn count(
        &mut self,
        id: u32,
        cutting: bool,
        now: Time,
        change: impl FnOnce(&mut Count) -> bool,
    ) -> bool {
        for row in &mut self.0 {
            // One that has all its sets again is as good as new.
            *row = row.map(|c| c.now(now)).filter(|c| !c.is_new());
        }
        let known = self.0.iter().position(|c| c.is_some_and(|c| c.id == id));
        let Some(place) = known.or_else(|| self.0.iter().position(Option::is_none)) else {
            return false;
        };
        let Some(row) = self.0.get_mut(place) else {
            return false;
        };
        let full = |rate: Rate| Count {
            left: rate.burst,
            since: now,
        };
        let client = row.get_or_insert(Client {
            id,
            usual: full(USUAL),
            cutting: full(CUTTING),
        });
        let (count, rate) = if cutting {
            (&mut client.cutting, CUTTING)
        } else {
            (&mut client.usual, USUAL)
        };
        let changed = change(count);
        count.left = count.left.min(rate.burst);
        changed
    }
}
