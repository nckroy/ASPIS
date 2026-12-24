// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The link itself: who is on it now, what they answer to the node, and what
//! was seen. It has no socket and no clock: the thread gives it both, and so
//! do the tests, which have the node's own stack at the other end.

use std::mem;
use std::net::Ipv6Addr;
use std::time::Duration;

use super::dhcp::{self, Server};
use super::frames::*;
use super::lies::Flood;
use super::places::{PACKET_MAX, RESOLVER, SCENE, is_place};
use super::scenes::Playing;
use super::{
    ANNOUNCED_EVERY, BEYOND, ECHO, Echoed, FAR, GATEWAY, NEAR, NEIGHBOR, PREFIX, PREFIX_2, ROUTER,
    ROUTER_2, Tally, in_prefix,
};

pub const ROUTER_CARD: Mac = [2, 0, 0, 0xc7, 5, 0xa];
pub const GATEWAY_CARD: Mac = [2, 0, 0, 0xc7, 5, 0xb];
pub const ROUTER_2_CARD: Mac = [2, 0, 0, 0xc7, 5, 0xc];
pub const NEIGHBOR_CARD: Mac = [2, 0, 0, 0xc7, 5, 2];
/// Whom nobody has a reason to send anything.
pub const LIAR: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xc75, 0xff);
pub const LIAR_CARD: Mac = [2, 0, 0, 0xc7, 5, 0xff];
/// The node that has, or claims, an address of the node's.
pub const TAKER_CARD: Mac = [2, 0, 0, 0xc7, 5, 0x99];
/// The node whose echo requests show what was read ([`Link::barrier`]).
pub const PROBER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xc75, 0xe);
pub const PROBER_CARD: Mac = [2, 0, 0, 0xc7, 5, 0xe];
/// The identifier of those requests.
pub const BARRIER: u16 = 0xc75e;

/// The hop limit that the routers announce, and the node starts with.
const HOPS: u8 = 64;
/// How long the made-up routers are alone with the node.
const HONEST_AFTER: Duration = Duration::from_secs(2);

/// What a router announces of [`PREFIX`], which is on the link.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Announces {
    /// A node makes its own address there.
    Plain,
    /// Addresses come from DHCPv6 alone.
    Managed,
    /// A node makes its own address, and DHCPv6 has other settings.
    Settings,
    /// As [`Plain`](Announces::Plain), and nothing but [`PREFIX_2`]. Nobody
    /// says that [`PREFIX`] ended.
    Renumbered,
}

/// **A router and a neighbor look whether the node is still there,** as each
/// does with a node that it hasn't heard from for a while (RFC 4861, section
/// 7.3.3): three questions at most, a second apart. If none is answered, a
/// real one sends the node nothing more.
#[derive(Default)]
pub struct Checks {
    /// For each of [`CHECKERS`]: its questions since the last answer, and when
    /// it asked last.
    asked: [(u8, Option<Duration>); 2],
    pub seen: Checked,
}

/// What came of [`Checks`].
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Checked {
    /// How often each of [`CHECKERS`] heard that the node is there.
    pub answered: [usize; 2],
    /// How often one asked three times and heard nothing.
    pub in_vain: usize,
}

const CHECKERS: [(Ipv6Addr, Mac); 2] = [(ROUTER, ROUTER_CARD), (NEIGHBOR, NEIGHBOR_CARD)];
const CHECK_TRIES: u8 = 3;
const CHECK_EVERY: Duration = Duration::from_secs(1);
/// How long after an answer the next check begins. **It isn't a whole second,**
/// or the questions could keep step with a limit that counts by the second.
const CHECK_AGAIN: Duration = Duration::from_millis(1370);

/// What the peer knows of the node, from what it sent.
#[derive(Clone, Copy, Default, Debug)]
pub struct Node {
    pub card: Mac,
    /// The address that isn't link-local which it sent a datagram from last.
    pub wide: Option<Ipv6Addr>,
}

pub struct Link {
    pub t: Tally,
    /// Once a scene was asked for: [`NEAR`] is there, and the announced
    /// routers pass on what is for [`BEYOND`] and [`NEIGHBOR`].
    pub wider: bool,
    /// What [`ROUTER`] announces. None if it isn't there.
    pub router: Option<Announces>,
    /// Whether [`ROUTER_2`] is there, which announces the same.
    pub second: bool,
    /// Routers that have died.
    pub dead: Vec<Ipv6Addr>,
    /// So many checks for duplicates get an answer: another node has the
    /// address already.
    pub objections: usize,
    pub servers: Vec<Server>,
    /// Behind the announced routers are the name server and the time servers
    /// of [`super::outside`], which the routers name and pass packets on to,
    /// and back. Without this they lead to nobody.
    pub outside: bool,
    /// Packets for those, from their IPv6 header on.
    pub passed: Vec<Vec<u8>>,
    pub node: Node,
    /// The node's own frames, one of each kind.
    pub kept: Vec<Vec<u8>>,
    /// What the next solicitation for a router brings besides. [`ROUTER`]
    /// is there [`HONEST_AFTER`] that.
    pub strangers: Vec<Vec<u8>>,
    honest_at: Option<Duration>,
    pub flood: Option<Flood>,
    /// Beside a flood.
    pub checks: Option<Checks>,
    /// Somebody lies in the routers' names, and they say nothing by
    /// themselves meanwhile. Otherwise their next word might hide that a lie
    /// was believed.
    pub lied: bool,
    pub playing: Option<Playing>,
    /// What goes to the node next.
    pub out: Vec<Vec<u8>>,
    /// The numbered echo requests that have no answer yet.
    unanswered: Vec<u16>,
    /// Lines for the run.
    pub lines: Vec<String>,
    /// The routers speak only when they are asked.
    pub quiet: bool,
    /// When they spoke last. The first time is a node's to ask for.
    announced: Duration,
}

impl Link {
    pub fn new() -> Link {
        Link {
            t: Tally::default(),
            wider: false,
            router: Some(Announces::Plain),
            second: false,
            dead: Vec::new(),
            objections: 0,
            servers: Vec::new(),
            outside: false,
            passed: Vec::new(),
            node: Node::default(),
            kept: Vec::new(),
            strangers: Vec::new(),
            honest_at: None,
            flood: None,
            checks: None,
            lied: false,
            playing: None,
            out: Vec::new(),
            unanswered: Vec::new(),
            lines: Vec::new(),
            quiet: false,
            announced: Duration::ZERO,
        }
    }

    /// The routers that announce themselves, and are alive.
    fn routers(&self) -> impl Iterator<Item = (Ipv6Addr, Mac)> + '_ {
        let first = self.router.map(|_| (ROUTER, ROUTER_CARD));
        let second = self.second.then_some((ROUTER_2, ROUTER_2_CARD));
        let all = first.into_iter().chain(second);
        all.filter(|(ip, _)| !self.dead.contains(ip))
    }

    /// The card of `target`, if somebody has that.
    fn card_of(&self, target: Ipv6Addr) -> Option<Mac> {
        let fixed = [(GATEWAY, GATEWAY_CARD), (NEIGHBOR, NEIGHBOR_CARD)];
        let near = self.wider.then_some((NEAR, NEIGHBOR_CARD));
        let mut all = self.routers().chain(fixed).chain(near);
        all.find(|(ip, _)| *ip == target).map(|(_, card)| card)
    }

    /// Whether what is for `to` gets there by the card `card`.
    fn arrives(&self, to: Ipv6Addr, card: Mac) -> bool {
        match to {
            FAR => card == GATEWAY_CARD,
            NEIGHBOR if card == NEIGHBOR_CARD => true,
            NEAR => self.wider && card == NEIGHBOR_CARD,
            NEIGHBOR | BEYOND => self.wider && self.routers().any(|(_, c)| c == card),
            _ => false,
        }
    }

    /// Has every router announce itself, and again after
    /// [`ANNOUNCED_EVERY`].
    pub fn announce(&mut self, now: Duration) {
        self.announced = now;
        self.speak();
    }

    fn speak(&mut self) {
        let what = self.router.unwrap_or(Announces::Plain);
        let all: Vec<_> = self.routers().collect();
        for router in all {
            self.t.announcements += 1;
            let names = self.outside.then_some(RESOLVER);
            self.out.push(announcement(router, what, names));
        }
    }

    /// What is due at this time.
    pub fn tick(&mut self, now: Duration) -> Vec<Vec<u8>> {
        if self.honest_at.is_some_and(|at| at <= now) {
            self.honest_at = None;
            self.t.honest = Some(now);
            self.router = Some(Announces::Plain);
            self.announce(now);
        }
        let silent = self.quiet || self.lied;
        if !silent && now.saturating_sub(self.announced) >= ANNOUNCED_EVERY {
            self.announce(now);
        }
        self.play_on(now);
        self.check(now);
        mem::take(&mut self.out)
    }

    /// The questions of [`Checks`] that are due.
    fn check(&mut self, now: Duration) {
        let (Some(c), Some(ip)) = (&mut self.checks, self.node.wide) else {
            return;
        };
        for ((from, card), (tries, last)) in CHECKERS.into_iter().zip(&mut c.asked) {
            let wait = if *tries == 0 {
                CHECK_AGAIN
            } else {
                CHECK_EVERY
            };
            if last.is_some_and(|at| now - at < wait) {
                continue;
            }
            if *tries == CHECK_TRIES {
                c.seen.in_vain += 1;
                *tries = 0;
            }
            (*tries, *last) = (*tries + 1, Some(now));
            let way = ((card, self.node.card), (from, ip));
            self.out
                .push(packet(way, ICMPV6, 255, solicitation(ip, card)));
        }
    }

    /// The node says to `to`, at the card `card`, that it is there. So its
    /// next check begins later.
    fn is_there(&mut self, to: Ipv6Addr, card: Mac) {
        let Some(c) = &mut self.checks else { return };
        if let Some(at) = CHECKERS.iter().position(|who| *who == (to, card)) {
            c.asked[at].0 = 0;
            c.seen.answered[at] += 1;
        }
    }

    /// What the link says to a frame of the node's.
    pub fn hears(&mut self, frame: &[u8], now: Duration) -> Vec<Vec<u8>> {
        // A packet that is too short for what it says it is gets no answer.
        let _ = self.answer(frame, now);
        mem::take(&mut self.out)
    }

    fn answer(&mut self, frame: &[u8], now: Duration) -> Option<()> {
        let p = match read(frame) {
            Read::Packet(p) => p,
            Read::Cut => {
                self.t.frames += 1;
                self.t.cut += 1;
                return None;
            }
            Read::Other => {
                self.t.others += 1;
                return None;
            }
        };
        self.t.frames += 1;
        if p.to_card == LIAR_CARD || p.to == LIAR {
            self.fail("the node", "sent a frame to the liar");
        }
        self.node.card = p.card;
        self.keep(frame, &p);
        if self.outside && is_place(p.to) {
            self.pass_on(&p, frame.get(ETHER..)?);
            return Some(());
        }
        match (p.next, *p.upper.first()?) {
            (ICMPV6, ROUTER_SOLICITATION) => {
                self.t.asked += 1;
                if self.lied {
                    // It has one that answers, and believed that it hasn't.
                    self.fail("the node", "looked for a router after a lie");
                }
                if !self.strangers.is_empty() {
                    self.out.append(&mut self.strangers);
                    self.honest_at = Some(now + HONEST_AFTER);
                }
                self.speak();
            }
            (ICMPV6, SOLICITATION) => self.solicited(&p, now)?,
            (ICMPV6, ADVERTISEMENT) if p.to == ALL_NODES => {
                self.t.defenses.push((now, ip(p.upper.get(8..24)?)?));
            }
            (ICMPV6, ADVERTISEMENT) => self.is_there(p.to, p.to_card),
            (ICMPV6, ECHO_REPLY) => {
                let number = u16_at(p.upper, 6)?;
                let ours = u16_at(p.upper, 4) == Some(BARRIER) && p.to == PROBER;
                let at = self.unanswered.iter().position(|n| ours && *n == number);
                match at {
                    Some(at) => _ = self.unanswered.swap_remove(at),
                    None => self.t.replies += 1,
                }
                // After a flood the first answer ends the scene, and those to
                // the other requests may come later.
                if let (Some(_), Some(playing)) = (at, &mut self.playing) {
                    playing.heard(number);
                }
            }
            (ICMPV6, ..=127) => self.t.errors += 1,
            (UDP, _) => self.datagram(&p, now)?,
            _ => {}
        }
        Some(())
    }

    /// The router passes a packet on to somebody outside.
    fn pass_on(&mut self, p: &Packet<'_>, packet: &[u8]) {
        if !self.routers().any(|(_, card)| card == p.to_card) || !in_prefix(p.from) {
            self.fail("the node", "sent a packet for a time server elsewhere");
            return;
        }
        self.node.wide = Some(p.from);
        self.t.passed.0 += 1;
        self.passed.push(one_hop_less(packet));
    }

    /// Has the time servers play another scene of theirs, by its name.
    pub fn servers_play(&mut self, scene: &str) -> Result<Vec<Vec<Vec<u8>>>, String> {
        if !self.outside {
            return Err("there are no time servers".into());
        }
        self.passed.push([&[SCENE], scene.as_bytes()].concat());
        Ok(vec![])
    }

    /// A packet comes from outside, and the router passes it to the node.
    pub fn comes(&mut self, packet: &[u8]) {
        let from = packet.get(8..24).and_then(ip);
        let to = packet.get(24..40).and_then(ip);
        let is_right = self.outside
            && packet.len() <= PACKET_MAX
            && from.is_some_and(is_place)
            && to.is_some()
            && to == self.node.wide;
        if !is_right {
            self.fail("the time servers", "sent what is no packet for the node");
            return;
        }
        self.t.passed.1 += 1;
        let mut frame = [&self.node.card[..], &ROUTER_CARD, &[0x86, 0xdd]].concat();
        frame.extend(one_hop_less(packet));
        self.out.push(frame);
    }

    /// Keeps the first frame of each kind.
    fn keep(&mut self, frame: &[u8], p: &Packet<'_>) {
        let kind = |p: &Packet<'_>| {
            let first = (p.next == ICMPV6).then(|| p.upper.first().copied());
            (p.next, first, p.from.is_unspecified())
        };
        let known = self.kept.iter().any(|f| match read(f) {
            Read::Packet(had) => kind(&had) == kind(p),
            _ => false,
        });
        if !known {
            self.kept.push(frame.to_vec());
        }
    }

    fn solicited(&mut self, p: &Packet<'_>, now: Duration) -> Option<()> {
        let target = ip(p.upper.get(8..24)?)?;
        // From `::` it is a check for duplicates.
        if p.from.is_unspecified() {
            if self.objections > 0 && in_prefix(target) {
                self.objections -= 1;
                self.t.taken.push(target);
                self.out.push(claim(target, TAKER_CARD));
            }
            return None;
        }
        self.t.solicited.push((now, target));
        if self.wider && target == BEYOND {
            self.fail(
                "the node",
                "looked for the node behind the router on the link",
            );
        }
        let card = self.card_of(target)?;
        self.t.found += 1;
        let router = ![NEIGHBOR, NEAR].contains(&target);
        // Asked for, and it replaces what the node knew.
        let flags = if router { IS_ROUTER } else { 0 } | ASKED_FOR | REPLACES;
        let body = advertisement(flags, target, card);
        let way = ((card, p.card), (target, p.from));
        self.out.push(packet(way, ICMPV6, 255, body));
        Some(())
    }

    fn datagram(&mut self, p: &Packet<'_>, now: Duration) -> Option<()> {
        let (from, to) = (u16_at(p.upper, 0)?, u16_at(p.upper, 2)?);
        let seen = Echoed {
            from: (p.from, from),
            to: (p.to, to),
            card: p.to_card,
            length: p.upper.len().checked_sub(8)?,
        };
        let data = p.upper.get(8..)?;
        let servers = (dhcp::SERVERS, dhcp::SERVERS_CARD, dhcp::SERVER_PORT);
        if self.wider && (p.to, p.to_card, to) == servers && from == dhcp::CLIENT_PORT {
            self.asked_servers(p, data, now);
            return Some(());
        }
        if self.wider && p.hop_limit < HOPS {
            self.fail("the node", "sent a datagram that can't go far");
        }
        if !p.from.is_unicast_link_local() {
            self.node.wide = Some(p.from);
        }
        if to != ECHO || !self.arrives(p.to, p.to_card) {
            self.t.strays.push(seen);
            return None;
        }
        self.t.echoes.push(seen);
        // The checksum is made anew, though a swap doesn't change it.
        let way = ((p.to_card, p.card), (p.to, p.from));
        self.out.push(packet(way, UDP, 64, udp(to, from, data)));
        Some(())
    }

    /// Each server hears it, and answers the node alone.
    fn asked_servers(&mut self, p: &Packet<'_>, data: &[u8], now: Duration) {
        let Some(asked) = dhcp::read(data) else {
            self.t.unread += 1;
            return;
        };
        for s in &mut self.servers {
            let Some((answer, did)) = s.answer(&asked) else {
                continue;
            };
            self.t.did.push((now, s.ip, did));
            let way = ((s.card, p.card), (s.ip, p.from));
            let body = udp(dhcp::SERVER_PORT, dhcp::CLIENT_PORT, &answer);
            self.out.push(packet(way, UDP, 64, body));
        }
        self.t.dhcp.push(dhcp::Heard {
            at: now,
            from: p.from,
            asked,
        });
    }

    /// An echo request to all nodes, with a number of its own. **The node's
    /// reply shows that it has looked at every frame before it,** since they
    /// come in order.
    pub fn barrier(&mut self, number: u16) {
        let way = ((PROBER_CARD, ALL_NODES_CARD), (PROBER, ALL_NODES));
        let body = echo_request(BARRIER, number, b"barrier");
        self.unanswered.push(number);
        self.out.push(packet(way, ICMPV6, 255, body));
    }
}

/// A packet that a router passes on. It was sent with more than one hop left.
fn one_hop_less(packet: &[u8]) -> Vec<u8> {
    let mut packet = packet.to_vec();
    if let Some(hops) = packet.get_mut(7) {
        *hops = hops.saturating_sub(1);
    }
    packet
}

/// Another node, at the card `card`, says that it has `target`, and nobody
/// asked it.
pub fn claim(target: Ipv6Addr, card: Mac) -> Vec<u8> {
    let way = ((card, ALL_NODES_CARD), (target, ALL_NODES));
    packet(way, ICMPV6, 255, advertisement(REPLACES, target, card))
}

/// A router's announcement (RFC 4861, section 4.2): it is a default router
/// for half an hour, and addresses in its network are on the link, for a day,
/// and preferred for four hours. A plain one names no MTU, as most routers do,
/// so it says nothing against a lie about that. It may name a name server too,
/// for as long as the router is one.
pub fn announcement(
    (router, card): (Ipv6Addr, Mac),
    what: Announces,
    names: Option<Ipv6Addr>,
) -> Vec<u8> {
    let (flags, own) = match what {
        Announces::Plain | Announces::Renumbered => (0, AUTONOMOUS),
        Announces::Managed => (MANAGED, 0),
        Announces::Settings => (OTHER, AUTONOMOUS),
    };
    let says = Says {
        flags,
        ..Says::PLAIN
    };
    let prefix = match what {
        Announces::Renumbered => PREFIX_2,
        _ => PREFIX,
    };
    let mut options = vec![
        card_option(card),
        prefix_option(prefix, 64, ON_LINK | own, (86_400, 14_400)),
    ];
    if what == Announces::Managed {
        options.push(mtu_option(1500));
    }
    if let Some(names) = names {
        options.push(names_option(names, Says::PLAIN.lifetime.into()));
    }
    let body = says.with(&options);
    let way = ((card, ALL_NODES_CARD), (router, ALL_NODES));
    packet(way, ICMPV6, 255, body)
}
