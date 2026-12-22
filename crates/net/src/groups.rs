// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The multicast groups that we listen to, and what we report of them
//! (MLD version 2, RFC 9777). Switches that filter multicast send a group's
//! frames only to those who reported it, so without reports nobody could
//! find us.
//!
//! The groups are the solicited-node groups of our addresses. All nodes'
//! group is never reported (RFC 9777, section 6).

use core::net::Ipv6Addr;

use crate::{
    addresses::ADDRESSES,
    send::{Record, RecordKind},
};

/// Every address has a group, and as many groups may be on their way out.
pub(crate) const GROUPS: usize = 2 * ADDRESSES;
/// How often a change is reported (RFC 9777, section 9.1).
const ROBUSTNESS: u8 = 2;
/// The longest that a query may let us wait before we answer, in seconds:
/// the usual value (RFC 9777, section 9.3). A code can say 2.3 hours, and
/// switches forget a group sooner than that. To answer early is harmless.
pub(crate) const ANSWER_WITHIN: u64 = 10;

/// A time that a random number has part in. A frame comes with no
/// randomness, so it only says how long the wait may be, and the next tick
/// draws it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum When {
    Never,
    /// At most so long after the first time.
    Draw {
        since: u64,
        most: u64,
    },
    At(u64),
}

impl When {
    /// When it needs something: to be drawn, or to be served.
    pub(crate) fn due(self) -> Option<u64> {
        match self {
            Self::Never => None,
            Self::Draw { since, .. } => Some(since),
            Self::At(at) => Some(at),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Group {
    ip: Ipv6Addr,
    /// How many of our addresses have it. With 0 we have left it.
    addresses: u8,
    /// How many reports still say that we joined or left it.
    left: u8,
}

#[derive(Clone, Debug)]
pub(crate) struct Groups {
    all: [Option<Group>; GROUPS],
    /// The next report of changes.
    pub(crate) change: When,
    /// The answer to a query.
    pub(crate) answer: When,
    answered: Option<u64>,
}

impl Groups {
    pub(crate) const fn new() -> Self {
        Self {
            all: [None; GROUPS],
            change: When::Never,
            answer: When::Never,
            answered: None,
        }
    }

    /// An address begins to use `ip`. The change is due at once.
    pub(crate) fn join(&mut self, ip: Ipv6Addr, now: u64) {
        if let Some(g) = self.all.iter_mut().flatten().find(|g| g.ip == ip) {
            g.addresses = g.addresses.saturating_add(1);
            if g.addresses > 1 {
                return;
            }
            g.left = ROBUSTNESS;
        } else {
            // One that we have left makes room: half of them are.
            let free = |g: &Option<Group>| g.is_none_or(|g| g.addresses == 0);
            let at = self.all.iter().position(Option::is_none);
            let Some(at) = at.or_else(|| self.all.iter().position(free)) else {
                return;
            };
            if let Some(place) = self.all.get_mut(at) {
                *place = Some(Group {
                    ip,
                    addresses: 1,
                    left: ROBUSTNESS,
                });
            }
        }
        self.change = When::At(now);
    }

    /// An address that used `ip` is gone.
    pub(crate) fn leave(&mut self, ip: Ipv6Addr, now: u64) {
        let Some(g) = self.all.iter_mut().flatten().find(|g| g.ip == ip) else {
            return;
        };
        g.addresses = g.addresses.saturating_sub(1);
        if g.addresses == 0 {
            g.left = ROBUSTNESS;
            self.change = When::At(now);
        }
    }

    /// Our link-local address is in use now. Routers ignored the reports
    /// that came from `::`, so all are sent again (RFC 3590, section 4).
    pub(crate) fn again(&mut self, now: u64) {
        for g in self.all.iter_mut().flatten() {
            g.left = ROBUSTNESS;
        }
        self.change = When::At(now);
    }

    /// A router asks, and wants its answer within `most`. An answer that is
    /// already on its way does for this question too if it is due by then.
    /// Otherwise it is drawn anew, so **no query can put an answer off**
    /// (RFC 9777, section 6.2). Every answer lists every group, and there is
    /// at most one in `second`.
    pub(crate) fn asked(&mut self, about: Option<Ipv6Addr>, most: u64, now: u64, second: u64) {
        let ours = |ip| {
            self.all
                .iter()
                .flatten()
                .any(|g| g.addresses > 0 && g.ip == ip)
        };
        if !about.is_none_or(ours) {
            return;
        }
        let since = self.answered.map_or(0, |at| at.saturating_add(second));
        let since = since.max(now);
        let most = most.min(second.saturating_mul(ANSWER_WITHIN));
        let end = since.max(now.saturating_add(most));
        let in_time = match self.answer {
            When::Never => false,
            When::Draw { since, most } => since.saturating_add(most) <= end,
            When::At(at) => at <= end,
        };
        if !in_time {
            let most = end - since;
            self.answer = When::Draw { since, most };
        }
    }

    /// The records that answer a query, and how many of them there are.
    pub(crate) fn listening(&mut self, now: u64) -> ([Record; GROUPS], usize) {
        self.answer = When::Never;
        self.answered = Some(now);
        self.records(|g| (g.addresses > 0).then_some(RecordKind::Listening))
    }

    /// The records of a report of changes. Afterwards [`Self::pending`]
    /// says if it has to be repeated.
    pub(crate) fn changes(&mut self) -> ([Record; GROUPS], usize) {
        self.change = When::Never;
        let records = self.records(|g| {
            (g.left > 0).then_some(match g.addresses {
                0 => RecordKind::Left,
                _ => RecordKind::Joined,
            })
        });
        for place in &mut self.all {
            if let Some(g) = place {
                g.left = g.left.saturating_sub(1);
                if g.left == 0 && g.addresses == 0 {
                    *place = None;
                }
            }
        }
        records
    }

    pub(crate) fn pending(&self) -> bool {
        self.all.iter().flatten().any(|g| g.left > 0)
    }

    fn records(&self, what: impl Fn(&Group) -> Option<RecordKind>) -> ([Record; GROUPS], usize) {
        let mut records = [Record {
            kind: RecordKind::Listening,
            group: Ipv6Addr::UNSPECIFIED,
        }; GROUPS];
        let found = self.all.iter().flatten();
        let found = found.filter_map(|g| {
            Some(Record {
                kind: what(g)?,
                group: g.ip,
            })
        });
        let mut count = 0;
        for (place, record) in records.iter_mut().zip(found) {
            *place = record;
            count += 1;
        }
        (records, count)
    }
}
