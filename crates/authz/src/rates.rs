// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How often each writer may send a set, and how much in it. It is kept in
//! memory alone, so a start forgets it. The numbers are Claude's defaults (13
//! and 97 of C30a's notes).

use aspis_interfaces::aspis::authz::v1::types::Change;
use idl_rt::view::Seq;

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
/// The KiB of usual sets, as about what their entries in the audit log take.
/// So one writer needs more than a day to fill the log. Revocations and deletions are
/// short, and aren't counted here.
pub const KIB: Rate = Rate {
    burst: 1_024,
    every: 30 * SECOND,
};
/// About what a change takes in the log beside its record, in octets.
const CHANGE: usize = 80;
/// Most clients whose counts are kept.
const CLIENTS: usize = 16;

/// What a set counts for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Load {
    /// It does nothing but revoke and delete.
    Cutting,
    /// Any other, with its KiB.
    Usual(u32),
}

impl Load {
    /// That of a set as it came, of which nothing is known yet.
    pub fn of(changes: &Seq<'_, Change<'_>>, records: usize) -> Self {
        if changes.iter().any(|c| matches!(c, Change::Put(_))) {
            let octets = changes.len().saturating_mul(CHANGE).saturating_add(records);
            // One that is longer than a call can be never has enough left.
            Self::Usual(octets.div_ceil(1_024).try_into().unwrap_or(u32::MAX))
        } else {
            Self::Cutting
        }
    }
}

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

    const fn full(rate: &Rate, now: Time) -> Self {
        Self {
            left: rate.burst,
            since: now,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Client {
    id: u32,
    usual: Count,
    kib: Count,
    cutting: Count,
}

impl Client {
    fn now(self, now: Time) -> Self {
        Self {
            id: self.id,
            usual: self.usual.now(&USUAL, now),
            kib: self.kib.now(&KIB, now),
            cutting: self.cutting.now(&CUTTING, now),
        }
    }

    const fn is_new(&self) -> bool {
        self.usual.left == USUAL.burst
            && self.kib.left == KIB.burst
            && self.cutting.left == CUTTING.burst
    }
}

/// The counts of the clients that have sent sets lately.
#[derive(Clone, Default, Debug)]
pub(crate) struct Rates([Option<Client>; CLIENTS]);

impl Rates {
    /// Whether the client may send a set now. If so, it is counted.
    pub fn take(&mut self, id: u32, load: Load, now: Time) -> bool {
        let Some(client) = self.client(id, now) else {
            return false;
        };
        let (sets, kib) = match load {
            Load::Cutting => (&mut client.cutting, None),
            Load::Usual(n) => (&mut client.usual, Some((&mut client.kib, n))),
        };
        let left = sets.left.checked_sub(1);
        let kib = kib.map(|(count, n)| (count.left.checked_sub(n), count));
        let (Some(left), None | Some((Some(_), _))) = (left, &kib) else {
            return false;
        };
        sets.left = left;
        if let Some((Some(left), count)) = kib {
            count.left = left;
        }
        true
    }

    /// The set wasn't looked at to its end, for no fault of the client's.
    pub fn give_back(&mut self, id: u32, load: Load, now: Time) {
        let Some(client) = self.client(id, now) else {
            return;
        };
        let more = |count: &mut Count, n, rate: &Rate| {
            count.left = count.left.saturating_add(n).min(rate.burst);
        };
        match load {
            Load::Cutting => more(&mut client.cutting, 1, &CUTTING),
            Load::Usual(n) => {
                more(&mut client.usual, 1, &USUAL);
                more(&mut client.kib, n, &KIB);
            }
        }
    }

    /// The client's counts as they are now. `None` if there are too many
    /// others.
    fn client(&mut self, id: u32, now: Time) -> Option<&mut Client> {
        for row in &mut self.0 {
            // One that has all its sets again is as good as new.
            *row = row.map(|c| c.now(now)).filter(|c| !c.is_new());
        }
        let known = self.0.iter().position(|c| c.is_some_and(|c| c.id == id));
        let place = known.or_else(|| self.0.iter().position(Option::is_none))?;
        Some(self.0.get_mut(place)?.get_or_insert(Client {
            id,
            usual: Count::full(&USUAL, now),
            kib: Count::full(&KIB, now),
            cutting: Count::full(&CUTTING, now),
        }))
    }
}
