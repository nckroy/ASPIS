// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's own addresses, and what routers announce about the link
//! (RFC 4861, section 6.3; RFC 4862).
//!
//! An address is checked for duplicates before it is used, and the check is
//! the same for each: a random wait, one probe with a nonce, and one second
//! without an objection.

use core::net::Ipv6Addr;

use crate::{Prefix, neighbors::ROUTERS};

/// The node's addresses: the link-local one, the fixed one, and
/// [`ANNOUNCED`] in prefixes that routers announced.
pub const ADDRESSES: usize = 2 + ANNOUNCED;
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

/// Where the knowledge of a prefix or a server comes from.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Origin {
    /// The places of the routers that announced it, one bit for each.
    routers: u8,
    /// Since when none of them is there.
    gone: u64,
    /// When it was announced last.
    heard: u64,
}

// Every router has a bit.
const _: () = assert!(ROUTERS <= 8);

impl Origin {
    /// Announced now by the router at that place, or by one that isn't a
    /// default router.
    pub(crate) fn new(router: Option<usize>, now: u64) -> Self {
        let mut origin = Self {
            routers: 0,
            gone: now,
            heard: now,
        };
        origin.announced(router, now);
        origin
    }

    pub(crate) fn announced(&mut self, router: Option<usize>, now: u64) {
        self.heard = now;
        if let Some(at) = router {
            self.routers |= 1 << at;
        } else if self.routers == 0 {
            self.gone = now;
        }
    }

    /// The router at that place is gone.
    pub(crate) fn lost(&mut self, router: usize, now: u64) {
        if self.is_from(router) {
            self.routers &= !(1 << router);
            if self.routers == 0 {
                self.gone = now;
            }
        }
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

/// A place in a table for something new: a free one, else that of the one
/// whose routers have all been gone longest, else that of the one that has
/// been silent longest, if that is `silent` counts. None if everything there
/// is alive.
pub(crate) fn place<T: Announced>(table: &[Option<T>], now: u64, silent: u64) -> Option<usize> {
    let origins = || {
        let all = table.iter().enumerate();
        all.filter_map(|(i, x)| Some((i, x.as_ref()?.origin())))
    };
    let free = table.iter().position(Option::is_none);
    let gone = || origins().filter(|(_, o)| !o.is_alive());
    let old = || origins().filter(|(_, o)| o.heard.saturating_add(silent) <= now);
    free.or_else(|| gone().min_by_key(|(_, o)| o.gone).map(|(i, _)| i))
        .or_else(|| old().min_by_key(|(_, o)| o.heard).map(|(i, _)| i))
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
    /// None for an address that no router gave.
    pub(crate) lifetime: Option<Lifetime>,
}

/// What a router said of an address in its prefix.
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

    pub(crate) fn is_deprecated(&self) -> bool {
        self.lifetime.is_some_and(|l| l.deprecated)
    }

    /// When it needs something, and what.
    pub(crate) fn next(&self) -> Option<(u64, AddressNeed)> {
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
        [expire, deprecate, step]
            .into_iter()
            .flatten()
            .min_by_key(|(at, _)| *at)
    }
}

impl Announced for Own {
    /// Only an address in an announced prefix is asked. Another one, if it
    /// were, would seem alive.
    fn origin(&self) -> Origin {
        self.lifetime.map_or(
            Origin {
                routers: u8::MAX,
                gone: u64::MAX,
                heard: u64::MAX,
            },
            |l| l.origin,
        )
    }
}
