// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The neighbors on the link: where their cards are, and whether they
//! answer (RFC 4861, section 7).
//!
//! The table has [`NEIGHBORS`] places. [`ROUTERS`] of them are for routers,
//! and nothing else ever takes one of those. **A frame from the wire never
//! makes an entry**, but for a router's announcement that is accepted.
//!
//! A neighbor is **known** once it has answered, and **unproved** while all
//! that we send it answers somebody whose address nobody has checked.
//! Strangers' addresses may be forged, so they have places and
//! solicitations of their own, and come last.

use core::net::Ipv6Addr;

use crate::{
    Advertisement, Mac,
    time::{Clock, Limit},
};

/// Every entry, those of routers included.
pub const NEIGHBORS: usize = 64;
/// The places for routers, the fixed gateway's included.
pub const ROUTERS: usize = 4;
/// Most neighbors of one kind, called or unproved, that haven't answered
/// yet. Routers aren't counted.
pub const UNANSWERED: usize = 8;
/// Solicitations before a neighbor counts as unreachable.
pub const TRIES: u8 = 3;
/// Most solicitations in a second for routers and known neighbors, and
/// again as many for the others.
pub const SOLICITATIONS: usize = 10;
/// How long a neighbor that didn't answer is unreachable, in seconds.
pub const DOWN_FOR: u64 = 3;
/// How long the traffic to a stale neighbor goes on before it is asked
/// (RFC 4861's DELAY_FIRST_PROBE_TIME), in seconds.
pub const DELAY: u64 = 5;
/// A router is asked when it hasn't answered for so long, in seconds. A
/// fixed gateway that doesn't answer is tried again after as long.
pub const PROVE_EVERY: u64 = 60;
/// When a new router finds no place, those that haven't answered for so
/// long are asked at once, in seconds.
pub const PROVE_WHEN_FULL: u64 = 10;

/// A neighbor's place: the routers' come first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Place(usize);

impl Place {
    /// Its place among the routers.
    pub(crate) fn router(self) -> Option<usize> {
        (self.0 < ROUTERS).then_some(self.0)
    }

    pub(crate) const fn of_router(at: usize) -> Self {
        Self(at)
    }
}

/// What we are waiting for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ask {
    /// Nothing.
    Idle,
    /// It has been asked `tries` times, and is asked again at `at`, or has
    /// failed then if it was asked [`TRIES`] times. With 0 tries this is
    /// also RFC 4861's state "delay".
    Due { at: u64, tries: u8 },
    /// It didn't answer. It isn't asked again before `until`.
    Down { until: u64 },
}

/// Which places and solicitations an entry may take.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Kind {
    Router,
    /// It has answered before.
    Known,
    /// It has answered before, and only strangers' traffic goes there. So
    /// strangers that do answer come after everybody else that does.
    Met,
    /// A peer that we call.
    Called,
    /// Only strangers' traffic goes there.
    Unproved,
}

impl Kind {
    /// Whether it is asked on the first of the two limits. Neither borrows
    /// from the other, so that strangers can't take a solicitation from a
    /// router or from a live peer.
    const fn has_answered(self) -> bool {
        matches!(self, Self::Router | Self::Known | Self::Met)
    }
}

/// How the times of RFC 4861 stand on this link, in counts.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Times {
    pub(crate) clock: Clock,
    /// How long an answer holds.
    pub(crate) reachable: u64,
    /// The time between two solicitations.
    pub(crate) retransmit: u64,
}

/// One neighbor.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Neighbor {
    pub(crate) ip: Ipv6Addr,
    /// Its card. None while it is looked for.
    pub(crate) mac: Option<Mac>,
    /// When it answered last.
    heard: Option<u64>,
    /// Somebody said that it has another card now. It is asked at its next
    /// use.
    doubted: bool,
    ask: Ask,
    /// When it was last asked.
    asked: Option<u64>,
    /// When it was last used.
    used: u64,
    unproved: bool,
}

impl Neighbor {
    /// One to look for at once.
    fn new(ip: Ipv6Addr, mac: Option<Mac>, now: u64, unproved: bool) -> Self {
        Self {
            ip,
            mac,
            heard: None,
            doubted: false,
            ask: Ask::Due { at: now, tries: 0 },
            asked: None,
            used: now,
            unproved,
        }
    }

    pub(crate) fn has_answered(&self) -> bool {
        self.heard.is_some()
    }

    pub(crate) fn is_down(&self) -> bool {
        matches!(self.ask, Ask::Down { .. })
    }

    /// Asks it, `after` from now at the earliest, unless it is being asked
    /// already. No neighbor is asked twice within the retransmission time.
    fn ask(&mut self, now: u64, after: u64, times: &Times) {
        let wanted = now.saturating_add(after);
        let earliest = self
            .asked
            .map_or(0, |at| at.saturating_add(times.retransmit));
        let at = wanted.max(earliest);
        match self.ask {
            Ask::Due { tries: 0, at: due } if at < due => self.ask = Ask::Due { at, tries: 0 },
            Ask::Due { .. } => {}
            Ask::Idle | Ask::Down { .. } => self.ask = Ask::Due { at, tries: 0 },
        }
    }

    /// Traffic goes there. A neighbor whose last answer is too old is asked
    /// soon, and the traffic goes on.
    fn touch(&mut self, now: u64, times: &Times) {
        self.used = now;
        let fresh = |at: u64| now < at.saturating_add(times.reachable);
        let stale = self.doubted || !self.heard.is_some_and(fresh);
        if self.ask == Ask::Idle && stale {
            self.ask(now, times.clock.seconds(DELAY), times);
        }
    }

    fn kind(&self) -> Kind {
        match (self.heard, self.unproved) {
            (Some(_), false) => Kind::Known,
            (Some(_), true) => Kind::Met,
            (None, false) => Kind::Called,
            (None, true) => Kind::Unproved,
        }
    }

    /// It says where it is (RFC 4861, section 7.2.5). Gives whether this is
    /// an answer to a solicitation. **What wasn't asked for never changes
    /// where its traffic goes.** At most the neighbor is asked again.
    fn advertised(&mut self, a: &Advertisement, now: u64) -> bool {
        let asked = matches!(self.ask, Ask::Due { tries: 1.., .. });
        let other = a.link.is_some() && a.link != self.mac;
        if !(a.solicited && asked) || (self.mac.is_some() && other && !a.replaces) {
            self.doubted |= self.mac.is_some() && other;
            return false;
        }
        let Some(mac) = a.link.or(self.mac) else {
            return false;
        };
        self.mac = Some(mac);
        self.heard = Some(now);
        self.doubted = false;
        self.ask = Ask::Idle;
        true
    }
}

/// A router: a neighbor, and for how long it wants to be a router.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Router {
    pub(crate) neighbor: Neighbor,
    /// Until when its announcement holds. None for a gateway that hasn't
    /// announced itself.
    pub(crate) until: Option<u64>,
    /// The operator's fixed gateway, which is never removed.
    pub(crate) gateway: bool,
    /// It failed its tries, and hasn't answered since. Only a gateway stays
    /// here so.
    pub(crate) failed: bool,
}

/// What a neighbor needs next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Need {
    /// It is asked, or asked once more.
    Solicitation(Place),
    /// Its last try had no answer.
    Failed(Place),
    /// Its time as an unreachable neighbor is over, or it is a router that
    /// has to be proved again.
    Again(Place),
}

/// Why a neighbor has no place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct NoPlace;

/// The table.
#[derive(Clone, Debug)]
pub(crate) struct Neighbors {
    routers: [Option<Router>; ROUTERS],
    others: [Option<Neighbor>; NEIGHBORS - ROUTERS],
    known: Limit<SOLICITATIONS>,
    new: Limit<SOLICITATIONS>,
}

impl Neighbors {
    pub(crate) const fn new() -> Self {
        Self {
            routers: [None; ROUTERS],
            others: [None; NEIGHBORS - ROUTERS],
            known: Limit::new(),
            new: Limit::new(),
        }
    }

    /// Forgets every neighbor, since the link is another one. What was sent
    /// still counts.
    pub(crate) fn clear(&mut self) {
        self.routers = [None; ROUTERS];
        self.others = [None; NEIGHBORS - ROUTERS];
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (Place, Kind, &Neighbor)> {
        let routers = self.routers.iter().enumerate();
        let routers =
            routers.filter_map(|(i, r)| Some((Place(i), Kind::Router, &r.as_ref()?.neighbor)));
        let others = self.others.iter().enumerate();
        let others = others.filter_map(|(i, n)| {
            let n = n.as_ref()?;
            Some((Place(ROUTERS + i), n.kind(), n))
        });
        routers.chain(others)
    }

    pub(crate) fn routers(&self) -> impl Iterator<Item = (usize, &Router)> {
        let all = self.routers.iter().enumerate();
        all.filter_map(|(i, r)| Some((i, r.as_ref()?)))
    }

    pub(crate) fn router(&self, at: usize) -> Option<&Router> {
        self.routers.get(at)?.as_ref()
    }

    pub(crate) fn router_mut(&mut self, at: usize) -> Option<&mut Router> {
        self.routers.get_mut(at)?.as_mut()
    }

    pub(crate) fn find(&self, ip: &Ipv6Addr) -> Option<Place> {
        self.iter()
            .find(|(_, _, n)| n.ip == *ip)
            .map(|(at, _, _)| at)
    }

    pub(crate) fn get(&self, at: Place) -> Option<&Neighbor> {
        match at.router() {
            Some(i) => Some(&self.router(i)?.neighbor),
            None => self.others.get(at.0 - ROUTERS)?.as_ref(),
        }
    }

    fn get_mut(&mut self, at: Place) -> Option<&mut Neighbor> {
        match at.router() {
            Some(i) => Some(&mut self.router_mut(i)?.neighbor),
            None => self.others.get_mut(at.0 - ROUTERS)?.as_mut(),
        }
    }

    /// Takes an entry away. A router's place is empty then.
    pub(crate) fn remove(&mut self, at: Place) {
        if let Some(place) = self.routers.get_mut(at.0) {
            *place = None;
        } else if let Some(place) = self.others.get_mut(at.0 - ROUTERS) {
            *place = None;
        }
    }

    /// Our own traffic goes to `ip`. Makes an entry if there is none, and
    /// says who lost theirs for it. `unproved` says that the traffic
    /// answers a stranger.
    ///
    /// A stranger only takes the place of a stranger. Once a kind has
    /// [`UNANSWERED`] entries that haven't answered, the one of them that
    /// was unused longest makes room.
    pub(crate) fn touch(
        &mut self,
        ip: Ipv6Addr,
        unproved: bool,
        now: u64,
        times: &Times,
    ) -> Result<(Place, Option<Ipv6Addr>), NoPlace> {
        let found = self.find(&ip);
        if let Some(at) = found
            && let Some(n) = self.get_mut(at)
        {
            n.touch(now, times);
            let joins = n.unproved && !unproved;
            n.unproved &= unproved;
            // One that we call from now on counts among those.
            let gone = if joins && at.router().is_none() && n.kind() == Kind::Called {
                self.make_room(Kind::Called, Some(at))
            } else {
                None
            };
            return Ok((at, gone));
        }
        let new = Neighbor::new(ip, None, now, unproved);
        let mut gone = self.make_room(new.kind(), None);
        if self.others.iter().all(Option::is_some) {
            let strangers = self.longest_unused(|n| n.unproved);
            let any = || self.longest_unused(|_| !unproved);
            let at = strangers.or_else(any).ok_or(NoPlace)?;
            gone = self.get(at).map(|n| n.ip);
            self.remove(at);
        }
        let free = self.others.iter().position(Option::is_none);
        let at = free.ok_or(NoPlace)?;
        if let Some(place) = self.others.get_mut(at) {
            *place = Some(new);
        }
        Ok((Place(ROUTERS + at), gone))
    }

    /// Takes an entry of a kind that hasn't answered away, if they fill
    /// their places. `but` stays, and isn't counted.
    fn make_room(&mut self, kind: Kind, but: Option<Place>) -> Option<Ipv6Addr> {
        let count = self
            .iter()
            .filter(|(at, k, _)| *k == kind && Some(*at) != but)
            .count();
        if count < UNANSWERED {
            return None;
        }
        let ip = but.and_then(|at| self.get(at)).map(|n| n.ip);
        let at = self.longest_unused(|n| n.kind() == kind && Some(n.ip) != ip)?;
        let gone = self.get(at).map(|n| n.ip);
        self.remove(at);
        gone
    }

    fn longest_unused(&self, may: impl Fn(&Neighbor) -> bool) -> Option<Place> {
        self.iter()
            .filter(|(at, _, n)| at.router().is_none() && may(n))
            .min_by_key(|(_, _, n)| n.used)
            .map(|(at, _, _)| at)
    }

    /// Accepts a router, and has it asked at once. None if every place is
    /// taken. An entry that it has as a neighbor moves.
    pub(crate) fn add_router(
        &mut self,
        ip: Ipv6Addr,
        mac: Option<Mac>,
        until: Option<u64>,
        gateway: bool,
        now: u64,
    ) -> Option<usize> {
        let at = self.routers.iter().position(Option::is_none)?;
        let mut neighbor = Neighbor::new(ip, mac, now, false);
        if let Some(old) = self.find(&ip) {
            if let Some(old) = self.get(old) {
                // It isn't asked more often for being a router now.
                neighbor.asked = old.asked;
                neighbor.heard = old.heard;
                neighbor.mac = old.mac.or(mac);
            }
            self.remove(old);
        }
        *self.routers.get_mut(at)? = Some(Router {
            neighbor,
            until,
            gateway,
            failed: false,
        });
        Some(at)
    }

    /// A router that we have announced itself again, from the card `mac`. A
    /// gateway that was given up is asked at once.
    pub(crate) fn announced(&mut self, at: usize, mac: Option<Mac>, now: u64, times: &Times) {
        let Some(n) = self.get_mut(Place(at)) else {
            return;
        };
        n.mac = n.mac.or(mac);
        // One that says it has another card is asked where it was. If it has
        // moved, it doesn't answer there, is removed, and comes back.
        let moved = mac.is_some() && mac != n.mac;
        n.doubted |= moved;
        if moved || n.is_down() {
            n.ask(now, 0, times);
        }
    }

    /// Has the routers asked that haven't answered for a while, since a new
    /// one found no place.
    pub(crate) fn doubt_routers(&mut self, now: u64, times: &Times) {
        let old = times.clock.seconds(PROVE_WHEN_FULL);
        for r in self.routers.iter_mut().flatten() {
            let n = &mut r.neighbor;
            if n.heard.is_none_or(|at| at.saturating_add(old) <= now) && !n.is_down() {
                n.ask(now, 0, times);
            }
        }
    }

    /// An advertisement for a neighbor. Gives the place of one that
    /// answered a solicitation with it.
    pub(crate) fn advertised(
        &mut self,
        a: &Advertisement,
        now: u64,
        times: &Times,
    ) -> Option<Place> {
        let at = self.find(&a.target)?;
        let n = self.get_mut(at)?;
        if n.advertised(a, now) {
            if let Some(r) = at.router().and_then(|i| self.router_mut(i)) {
                r.failed = false;
            }
            return Some(at);
        }
        // A router is asked at once, used or not.
        if n.doubted && at.router().is_some() {
            n.ask(now, 0, times);
        }
        None
    }

    /// When the next neighbor needs something, and what. With `now`, the
    /// need is the one to serve then: routers first, then live peers, and
    /// unproved ones last.
    pub(crate) fn next(&self, now: u64, times: &Times) -> Option<(u64, Need)> {
        let second = times.clock.seconds(1);
        let known = self.solicitation(true, self.known.ready(second), now);
        let new = self.solicitation(false, self.new.ready(second), now);
        let rest = self.iter().filter_map(|(place, kind, n)| match n.ask {
            Ask::Due { at, tries: TRIES.. } => Some((at, Need::Failed(place))),
            Ask::Due { .. } => None,
            Ask::Down { until } => Some((until, Need::Again(place))),
            Ask::Idle if kind == Kind::Router => {
                let every = times.clock.seconds(PROVE_EVERY);
                let at = n.heard.unwrap_or(0).saturating_add(every);
                Some((at, Need::Again(place)))
            }
            Ask::Idle => None,
        });
        known.into_iter().chain(new).chain(rest).min_by_key(|x| x.0)
    }

    /// The next solicitation on one of the two limits, which has one from
    /// `ready` on.
    fn solicitation(&self, answered: bool, ready: u64, now: u64) -> Option<(u64, Need)> {
        let due = || {
            self.iter().filter_map(|(place, kind, n)| match n.ask {
                Ask::Due { at, tries: ..TRIES } if kind.has_answered() == answered => {
                    Some((at, kind, place))
                }
                _ => None,
            })
        };
        let at = due().map(|(at, _, _)| at).min()?.max(ready);
        let (_, _, place) = due()
            .filter(|(due, _, _)| *due <= at.max(now))
            .min_by_key(|(due, kind, _)| (*kind, *due))?;
        Some((at, Need::Solicitation(place)))
    }

    /// A solicitation for the neighbor goes out now.
    pub(crate) fn solicited(&mut self, at: Place, now: u64, times: &Times) {
        let kind = self.iter().find(|(p, _, _)| *p == at).map(|(_, k, _)| k);
        if let Some(n) = self.get_mut(at) {
            let tries = match n.ask {
                Ask::Due { tries, .. } => tries.saturating_add(1),
                _ => 1,
            };
            n.asked = Some(now);
            n.ask = Ask::Due {
                at: now.saturating_add(times.retransmit),
                tries,
            };
            if kind.is_some_and(Kind::has_answered) {
                self.known.take(now);
            } else {
                self.new.take(now);
            }
        }
    }

    /// It can't be asked yet, since we have no address to ask from. That is
    /// no try.
    pub(crate) fn put_off(&mut self, at: Place, until: u64) {
        if let Some(n) = self.get_mut(at)
            && let Ask::Due { at, .. } = &mut n.ask
        {
            *at = until;
        }
    }

    /// Its tries are over: it is unreachable for `down` counts. A neighbor
    /// that had answered before is forgotten instead, so that the next
    /// traffic looks for it anew, wherever its card is now.
    pub(crate) fn failed(&mut self, at: Place, now: u64, down: u64) {
        let Some(n) = self.get_mut(at) else { return };
        if n.heard.is_some() && at.router().is_none() {
            self.remove(at);
            return;
        }
        n.mac = None;
        n.doubted = false;
        n.ask = Ask::Down {
            until: now.saturating_add(down),
        };
        if let Some(r) = at.router().and_then(|i| self.router_mut(i)) {
            r.failed = true;
        }
    }

    /// [`Need::Again`]: a router is asked, and another neighbor forgotten.
    pub(crate) fn again(&mut self, at: Place, now: u64, times: &Times) {
        if at.router().is_none() {
            self.remove(at);
        } else if let Some(n) = self.get_mut(at) {
            n.ask(now, 0, times);
        }
    }

    /// Whether the table keeps to its bounds. For tests.
    #[cfg(feature = "testing")]
    pub(crate) fn audit(&self) -> Result<(), &'static str> {
        for (at, kind, n) in self.iter() {
            if self.find(&n.ip) != Some(at) {
                return Err("two entries for one neighbor");
            }
            if n.mac.is_none() && n.ask == Ask::Idle {
                return Err("nobody looks for a neighbor");
            }
            if kind == Kind::Called || kind == Kind::Unproved {
                let same = self.iter().filter(|(_, k, _)| *k == kind).count();
                if same > UNANSWERED {
                    return Err("too many neighbors that haven't answered");
                }
            }
        }
        Ok(())
    }
}
