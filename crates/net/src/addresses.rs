// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's own addresses, and what routers announce about the link
//! (RFC 4861, section 6.3; RFC 4862).
//!
//! An address is checked for duplicates before it is used, and the check is
//! the same for each: a random wait, one probe with a nonce, and one second
//! without an objection.

use core::{cmp::Reverse, net::Ipv6Addr};

use crate::{Prefix, neighbors::ROUTERS};

/// The node's addresses: the link-local one, the fixed one,
/// [`ANNOUNCED`] in prefixes that routers announced, and one from a DHCPv6
/// server.
pub const ADDRESSES: usize = 3 + ANNOUNCED;
/// Most addresses in announced prefixes.
pub const ANNOUNCED: usize = 6;
/// Most announced prefixes that are on the link.
pub const PREFIXES: usize = 8;
/// Most DNS servers.
pub const DNS_SERVERS: usize = 3;

/// The place of the link-local address.
pub(crate) const LINK_LOCAL: usize = 0;
/// The place of the fixed address.
pub(crate) const FIXED: usize = 1;
/// The first place of an address in an announced prefix. There are
/// [`ANNOUNCED`] of them.
pub(crate) const FIRST_ANNOUNCED: usize = FIXED + 1;
/// The place of the leased address, from a DHCPv6 server.
pub(crate) const LEASED: usize = ADDRESSES - 1;

// The announced ones end where the leased one is.
const _: () = assert!(FIRST_ANNOUNCED + ANNOUNCED == LEASED);

/// Collisions before an address is given up for a while.
pub(crate) const COLLISIONS: u8 = 3;
/// For how long, in seconds. An address that was in use for as long starts
/// its count of collisions again.
pub const FAILED_FOR: u64 = 600;
/// A second claim within so many seconds takes the address away.
pub const DEFEND_FOR: u64 = 10;

/// Most of a router's lifetime that counts, in seconds: the most that RFC
/// 4861, section 6.2.1 lets a router send.
pub const ROUTER_LIFETIME_MAX: u32 = 9000;
/// Most of the lifetime of a prefix, of an address in it, and of a DNS
/// server that counts, in seconds.
pub const PREFIX_LIFETIME_MAX: u32 = 86_400;
/// An announcement can't shorten an address's time to less (RFC 4862,
/// section 5.5.3), in seconds.
pub const TWO_HOURS: u32 = 7200;
/// What nobody has announced for so long gives up its place in a full
/// table, in seconds: the longest that a router may be silent (RFC 4861,
/// section 6.2.1).
pub const SILENT_FOR: u64 = 1800;

/// A prefix that so many announcements of its router in a row don't name is
/// one that the router has no longer, though it never said so. New
/// conversations use another then. One announcement isn't enough: a router may
/// spread its options over two (RFC 4861, section 6.2.3).
pub(crate) const LEFT_OUT: u8 = 3;

/// Where the knowledge of a prefix or a server comes from.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Origin {
    /// The places of the routers that announced it, one bit for each.
    routers: u8,
    /// One of them has answered us. That stays when they are gone.
    proved: bool,
    /// When it was announced first.
    since: u64,
    /// When it was announced last.
    heard: u64,
    /// When one that isn't a default router announced it last.
    told: Option<u64>,
    /// How many announcements of each router left it out since the last that
    /// had it.
    left_out: [u8; ROUTERS],
}

// Every router has a bit.
const _: () = assert!(ROUTERS <= 8);

impl Origin {
    /// Announced now by the router at that place, or by one that isn't a
    /// default router.
    pub(crate) fn new(router: Option<usize>, now: u64) -> Self {
        let mut origin = Self {
            routers: 0,
            proved: false,
            since: now,
            heard: now,
            told: None,
            left_out: [0; ROUTERS],
        };
        origin.announced(router, now);
        origin
    }

    pub(crate) fn announced(&mut self, router: Option<usize>, now: u64) {
        self.heard = now;
        match router {
            Some(at) => {
                self.routers |= 1 << at;
                if let Some(n) = self.left_out.get_mut(at) {
                    *n = 0;
                }
            }
            None => self.told = Some(now),
        }
    }

    /// The router at that place announces itself. What it names is
    /// [`announced`](Self::announced) after this.
    pub(crate) fn may_be_left_out(&mut self, router: usize) {
        if let Some(n) = self.left_out.get_mut(router) {
            *n = n.saturating_add(1);
        }
    }

    /// Whether the last [`LEFT_OUT`] announcements of the router at that place
    /// didn't name it.
    pub(crate) fn is_left_out(&self, router: usize) -> bool {
        self.left_out.get(router).is_some_and(|n| *n >= LEFT_OUT)
    }

    /// The router at that place is gone.
    pub(crate) fn lost(&mut self, router: usize) {
        self.routers &= !(1 << router);
    }

    /// The router at that place has answered.
    pub(crate) fn proved(&mut self, router: usize) {
        self.proved |= self.is_from(router);
    }

    /// Whether a router that isn't a default router announced it within the
    /// last `silent` counts.
    pub(crate) fn is_told(&self, now: u64, silent: u64) -> bool {
        self.told.is_some_and(|at| now < at.saturating_add(silent))
    }

    pub(crate) fn is_from(&self, router: usize) -> bool {
        self.routers & (1 << router) != 0
    }

    /// Whether a router that announced it is there.
    pub(crate) fn is_alive(&self) -> bool {
        self.routers != 0
    }
}

/// Something that a router announces for a time.
pub(crate) trait Announced {
    fn origin(&self) -> Origin;
}

/// A place in a table for something new: a free one, else that of one that
/// nobody would miss, else that of the one that has been silent longest, if
/// that is `silent` counts. None if there is none of those.
///
/// Anybody can say in a router's name that it stops, and then make up
/// prefixes. So what was there before an attack must outlast what the attack
/// brought. These may go, in this order, and of two alike the newer one:
///
/// 1. one whose routers are gone, if it isn't `used` or has been silent for
///    so long;
/// 2. one whose routers are gone and never answered;
/// 3. one whose routers have yet to answer, if it came before now;
/// 4. one whose routers answered, and are gone, if none is there whose
///    routers have yet to answer.
///
/// **The last one whose routers are gone, if it is used and not silent,
/// stays.** With two of them the newer one goes, so that nobody can fill the
/// table and leave.
pub(crate) fn place<T: Announced>(
    table: &[Option<T>],
    used: impl Fn(&T) -> bool,
    now: u64,
    silent: u64,
) -> Option<usize> {
    let all = || {
        let all = table.iter().enumerate();
        all.filter_map(|(i, x)| x.as_ref().map(|x| (i, x, x.origin())))
    };
    if let Some(free) = table.iter().position(Option::is_none) {
        return Some(free);
    }
    let is_old = |o: &Origin| o.heard.saturating_add(silent) <= now;
    let gone = all().filter(|(_, _, o)| !o.is_alive()).count();
    let new = all().any(|(_, _, o)| o.is_alive() && !o.proved);
    let order = |x: &T, o: &Origin| match (o.is_alive(), o.proved) {
        (false, _) if !used(x) || is_old(o) => Some(1),
        (false, _) if gone == 1 => None,
        (false, false) => Some(2),
        (true, false) if o.since < now => Some(3),
        (false, true) if !new => Some(4),
        _ => None,
    };
    let first = all().filter_map(|(i, x, o)| Some((order(x, &o)?, Reverse(o.since), i)));
    let old = || {
        let old = all().filter(|(_, _, o)| is_old(o));
        old.min_by_key(|(_, _, o)| o.heard).map(|(i, _, _)| i)
    };
    first.min().map(|(_, _, i)| i).or_else(old)
}

/// A prefix whose addresses are on the link (RFC 4861's Prefix List).
#[derive(Clone, Copy, Debug)]
pub(crate) struct OnLink {
    pub(crate) prefix: Prefix,
    pub(crate) until: u64,
    pub(crate) origin: Origin,
}

/// A DNS server (RFC 8106).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Dns {
    pub(crate) ip: Ipv6Addr,
    pub(crate) until: u64,
    pub(crate) origin: Origin,
}

impl Announced for OnLink {
    fn origin(&self) -> Origin {
        self.origin
    }
}

impl Announced for Dns {
    fn origin(&self) -> Origin {
        self.origin
    }
}

/// Where an address stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Step {
    /// The next tick draws how long it waits.
    New { since: u64 },
    /// It waits before its check.
    Waiting { until: u64 },
    /// Its probe is out.
    Probing { until: u64 },
    /// No other node objected.
    Used { since: u64 },
    /// Another node has it, and this one tries again later.
    Failed { until: u64 },
}

/// What an address needs next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AddressNeed {
    /// Its valid lifetime is over.
    Expire,
    /// Its preferred lifetime is over.
    Deprecate,
    /// The next step.
    Step,
}

/// One of the node's addresses.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Own {
    pub(crate) ip: Ipv6Addr,
    pub(crate) prefix: Prefix,
    pub(crate) step: Step,
    /// How often this prefix's address has collided, which picks the
    /// identifier.
    pub(crate) count: u32,
    /// Collisions since it was in use for a while.
    pub(crate) collisions: u8,
    /// The nonce of its probe. It stays, in case the probe comes back late.
    pub(crate) nonce: Option<[u8; 6]>,
    /// When it was defended last.
    pub(crate) defended: Option<u64>,
    /// Its solicited-node group was reported.
    pub(crate) joined: bool,
    /// None for an address that nobody gave: the link-local and the fixed one.
    pub(crate) lifetime: Option<Lifetime>,
}

/// What a router said of an address in its prefix, or a DHCPv6 server of the
/// one that it gave. That one has no router.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Lifetime {
    pub(crate) preferred: u64,
    pub(crate) deprecated: bool,
    pub(crate) valid: u64,
    pub(crate) origin: Origin,
}

impl Own {
    pub(crate) fn new(
        ip: Ipv6Addr,
        prefix: Prefix,
        count: u32,
        lifetime: Option<Lifetime>,
        now: u64,
    ) -> Self {
        Self {
            ip,
            prefix,
            step: Step::New { since: now },
            count,
            collisions: 0,
            nonce: None,
            defended: None,
            joined: false,
            lifetime,
        }
    }

    pub(crate) fn is_used(&self) -> bool {
        matches!(self.step, Step::Used { .. })
    }

    pub(crate) fn is_failed(&self) -> bool {
        matches!(self.step, Step::Failed { .. })
    }

    /// Whether a DHCPv6 server gave it. It says nothing about what is on the
    /// link, so its prefix has 128 bits (RFC 9915, section 18.2.10.1: must).
    /// The announced ones have 64.
    pub(crate) fn is_leased(&self) -> bool {
        self.lifetime.is_some() && self.prefix.length() == 128
    }

    pub(crate) fn is_deprecated(&self) -> bool {
        self.lifetime.is_some_and(|l| l.deprecated)
    }

    /// When it needs something, and what.
    pub(crate) fn needs(&self) -> impl Iterator<Item = (u64, AddressNeed)> {
        let step = match self.step {
            Step::New { since } => Some(since),
            Step::Waiting { until } | Step::Probing { until } | Step::Failed { until } => {
                Some(until)
            }
            Step::Used { .. } => None,
        };
        let step = step.map(|at| (at, AddressNeed::Step));
        let life = self.lifetime.as_ref();
        let expire = life.map(|l| (l.valid, AddressNeed::Expire));
        let deprecate = life.filter(|l| !l.deprecated);
        let deprecate = deprecate.map(|l| (l.preferred, AddressNeed::Deprecate));
        [expire, deprecate, step].into_iter().flatten()
    }
}

impl Announced for Own {
    /// Only an address in an announced prefix is asked. Another one, if it
    /// were, would seem alive.
    fn origin(&self) -> Origin {
        self.lifetime.map_or(
            Origin {
                routers: u8::MAX,
                proved: true,
                since: 0,
                heard: u64::MAX,
                told: None,
                left_out: [0; ROUTERS],
            },
            |l| l.origin,
        )
    }
}
