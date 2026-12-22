// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where other nodes are: from a node's authority, which is the first
//! location hint, to addresses to try.
//!
//! It is a part of the network server's process and not a service, since
//! nobody else asks. It knows two sources: what an operator configured, and
//! where a node last proved itself.
//!
//! **An address is only a hint.** It says where to try, never who answers.
//! The certificate of whoever answers decides that.

use core::{cmp::Reverse, net::Ipv6Addr};

use aspis_object_id::Uuid;

use crate::addr::is_node;

/// The most nodes with an address here.
pub const NODES: usize = 64;
/// The most addresses of one node.
pub const LOCATIONS: usize = 4;
/// How long an address that failed is tried last, in seconds. Then it has
/// its place again, as after a reboot of the node that had it.
pub const FAILED_FOR: u64 = 600;

/// An address and a UDP port where a node may be.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Location {
    ip: Ipv6Addr,
    port: u16,
}

impl Location {
    /// None if no node can be there: the address isn't one that a node can
    /// have, or the port is 0.
    pub const fn new(ip: Ipv6Addr, port: u16) -> Option<Self> {
        if is_node(&ip) && port != 0 {
            Some(Self { ip, port })
        } else {
            None
        }
    }

    /// The address.
    pub const fn ip(&self) -> &Ipv6Addr {
        &self.ip
    }

    /// The port, never 0.
    pub const fn port(&self) -> u16 {
        self.port
    }
}

/// The addresses to try for one node, best first. There is at least one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Candidates {
    first: Location,
    rest: [Option<Location>; LOCATIONS - 1],
}

impl Candidates {
    /// The best one.
    pub const fn first(&self) -> Location {
        self.first
    }

    /// Each, best first.
    pub fn iter(&self) -> impl Iterator<Item = Location> {
        core::iter::once(self.first).chain(self.rest.into_iter().flatten())
    }
}

/// There is no room, and nothing here may be given up for it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Full;

#[derive(Clone, Copy, Debug)]
struct Entry {
    location: Location,
    configured: bool,
    /// When a node last proved itself there.
    proved: Option<u64>,
    /// When it last failed, if that was after `proved`.
    failed: Option<u64>,
    /// The node was refused after it had been let in, and hasn't proved
    /// itself here since.
    refused: bool,
}

#[derive(Clone, Copy, Debug)]
struct Node {
    authority: Uuid,
    /// In the order that they came, and then the free places.
    entries: [Option<Entry>; LOCATIONS],
}

impl Node {
    fn known(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().flatten()
    }

    fn is_configured(&self) -> bool {
        self.known().any(|e| e.configured)
    }

    /// The entry for `location`, made if it isn't there: in a free place, or
    /// else in that of the address that was proved longest ago and isn't
    /// configured.
    fn entry(&mut self, location: Location) -> Result<&mut Entry, Full> {
        let known = |e: &Option<Entry>| e.is_some_and(|e| e.location == location);
        let mut at = self.entries.iter().position(known);
        if at.is_none() {
            at = self.entries.iter().position(Option::is_none);
        }
        if at.is_none() {
            let gone = oldest(self.entries.iter().map(|e| match e {
                Some(e) if !e.configured => Some(e.proved),
                _ => None,
            }))
            .ok_or(Full)?;
            // Those after it move up, and the last place is free.
            self.entries.get_mut(gone..).ok_or(Full)?.rotate_left(1);
            at = Some(LOCATIONS - 1);
            *self.entries.last_mut().ok_or(Full)? = None;
        }
        let place = at.and_then(|at| self.entries.get_mut(at)).ok_or(Full)?;
        Ok(place.get_or_insert(Entry {
            location,
            configured: false,
            proved: None,
            failed: None,
            refused: false,
        }))
    }
}

/// The addresses of other nodes. It is about 16 KiB, so it belongs in a
/// static.
///
/// Times are readings of one clock that never goes back.
#[derive(Clone, Debug)]
pub struct Locator {
    nodes: [Option<Node>; NODES],
    failed_for: u64,
}

impl Locator {
    /// With no addresses. `counts` is the clock's counts in a second.
    pub const fn new(counts: u64) -> Self {
        Self {
            nodes: [None; NODES],
            failed_for: counts.saturating_mul(FAILED_FOR),
        }
    }

    /// Adds an address that an operator configured. It stays for good, and
    /// may take the place of a node or an address that isn't configured.
    pub fn configure(&mut self, authority: Uuid, location: Location) -> Result<(), Full> {
        self.node(authority)?.entry(location)?.configured = true;
        Ok(())
    }

    /// The addresses to try for a node. None says that nothing is known of
    /// where it is, which isn't the same as a node that can't be reached.
    ///
    /// The order is: where the node proved itself last, then before that,
    /// then the other configured addresses in the order that they were
    /// given, then those that failed, the oldest failure first.
    pub fn candidates(&self, authority: Uuid, now: u64) -> Option<Candidates> {
        let node = self.find(authority)?;
        let mut place = 0;
        let mut entries = node.entries.map(|e| {
            place += 1;
            (place, e)
        });
        entries.sort_unstable_by_key(|(place, e)| {
            let failed = e.and_then(|e| self.still_failed(&e, now));
            let proved = Reverse(e.and_then(|e| e.proved));
            (e.is_none(), failed, proved, *place)
        });
        let [first, rest @ ..] = entries.map(|(_, e)| e.map(|e| e.location));
        Some(Candidates {
            first: first?,
            rest,
        })
    }

    /// Says that a node proved at `now` that it is at `location`.
    ///
    /// **Only for a peer whose certificate was checked** and whose
    /// authority it names. Whoever calls this for anybody else lets a
    /// stranger say where a node is.
    ///
    /// A new address takes the place of the one that was proved longest
    /// ago, and a new node that of the node that was. It isn't kept, which
    /// is [`Full`], where everything is configured.
    pub fn proved(&mut self, authority: Uuid, location: Location, now: u64) -> Result<(), Full> {
        let entry = self.node(authority)?.entry(location)?;
        entry.proved = Some(now);
        entry.failed = None;
        entry.refused = false;
        Ok(())
    }

    /// Says that an attempt at `location` failed at `now`. The address goes
    /// to the end, for [`FAILED_FOR`] seconds. Nothing happens for one that
    /// isn't here.
    pub fn failed(&mut self, authority: Uuid, location: Location, now: u64) {
        let entry = self
            .nodes
            .iter_mut()
            .flatten()
            .find(|n| n.authority == authority)
            .and_then(|n| {
                let mut entries = n.entries.iter_mut().flatten();
                entries.find(|e| e.location == location)
            });
        if let Some(entry) = entry {
            entry.failed = Some(now);
        }
    }

    /// Says that a node which had been let in is refused now. The addresses
    /// where it proved itself are forgotten. Those that are configured stay
    /// and may be tried, but [`Self::owners`] leaves them out until the node
    /// proves itself there again.
    ///
    /// **Not for a node that is refused as soon as it comes:** anybody can
    /// show an old certificate of a good node's.
    pub fn refused(&mut self, authority: Uuid) {
        let of = |n: &Option<Node>| n.is_some_and(|n| n.authority == authority);
        let Some(place) = self.nodes.iter_mut().find(|n| of(n)) else {
            return;
        };
        let Some(node) = place else { return };
        let mut kept = node.entries.into_iter().flatten().filter(|e| e.configured);
        node.entries = core::array::from_fn(|_| {
            kept.next().map(|e| Entry {
                proved: None,
                refused: true,
                ..e
            })
        });
        if !node.is_configured() {
            *place = None;
        }
    }

    /// The nodes that were configured at this address or proved themselves
    /// there, whatever the port. It doesn't say that one is there now:
    /// anybody can write an address on a datagram.
    pub fn owners(&self, ip: &Ipv6Addr) -> impl Iterator<Item = Uuid> {
        let nodes = self.nodes.iter().flatten();
        let at = nodes.filter(move |n| n.known().any(|e| e.location.ip == *ip && !e.refused));
        at.map(|n| n.authority)
    }

    /// Whether an address has an owner.
    pub fn knows(&self, ip: &Ipv6Addr) -> bool {
        self.owners(ip).next().is_some()
    }

    fn still_failed(&self, entry: &Entry, now: u64) -> Option<u64> {
        entry
            .failed
            .filter(|at| now.saturating_sub(*at) < self.failed_for)
    }

    fn find(&self, authority: Uuid) -> Option<&Node> {
        self.nodes
            .iter()
            .flatten()
            .find(|n| n.authority == authority)
    }

    /// The node's entry, made if it isn't there: in a free place, or else in
    /// that of the node that proved itself longest ago and has no configured
    /// address.
    fn node(&mut self, authority: Uuid) -> Result<&mut Node, Full> {
        let at = self
            .nodes
            .iter()
            .position(|n| n.is_some_and(|n| n.authority == authority))
            .or_else(|| self.nodes.iter().position(Option::is_none))
            .or_else(|| {
                oldest(self.nodes.iter().map(|n| match n {
                    Some(n) if !n.is_configured() => Some(n.known().filter_map(|e| e.proved).max()),
                    _ => None,
                }))
            })
            .ok_or(Full)?;
        let place = self.nodes.get_mut(at).ok_or(Full)?;
        if place.is_none_or(|n| n.authority != authority) {
            *place = None;
        }
        Ok(place.get_or_insert(Node {
            authority,
            entries: [None; LOCATIONS],
        }))
    }
}

/// The place with the earliest time. None is a place that must stay.
fn oldest(times: impl Iterator<Item = Option<Option<u64>>>) -> Option<usize> {
    times
        .enumerate()
        .filter_map(|(i, t)| Some((t?, i)))
        .min()
        .map(|(_, i)| i)
}
