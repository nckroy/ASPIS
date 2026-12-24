// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A [`Stack`] that is watched: what must always hold is checked after each
//! call, from the outside, from the frames that went in and came out.
//!
//! The tests of single cases, the seeded link model (`super::world`) and
//! the fuzz target `net-stack` all drive this.

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};
use core::net::Ipv6Addr;

use super::{
    checksum,
    dhcp::{Sent as Question, read_answer, read_sent},
    group_mac, group_of,
};
use crate::{
    Address, Keep, Local, Mac, Message, Stack,
    addresses::{ADDRESSES, ANNOUNCED, DEFEND_FOR, PREFIX_LIFETIME_MAX, TWO_HOURS},
    groups::ANSWER_WITHIN,
    nd::NdOption,
    neighbors::{ANSWERS_KNOWN, NEIGHBORS, ROUTERS, SOLICITATIONS, SOLICITATIONS_NEW_ROUTERS},
    receive,
    stack::{
        ANSWERS, AddressState, Config, ECHOES, Headers, Inbound, LINES, Line, Out, Outbound,
        Refused, Sent, Session, TIMERS, WAITING,
    },
};

/// xorshift64*: seeded, so a failure repeats.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn seeded(seed: u64) -> Self {
        // The multiplier is odd, so only one seed gives 0.
        Self((seed.wrapping_add(1)).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1 << 63)
    }

    pub fn draw(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Below `n`, which isn't 0.
    pub fn below(&mut self, n: u64) -> u64 {
        (self.draw() >> 16) % n
    }

    /// True in `percent` of 100 cases.
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn octets<const N: usize>(&mut self) -> [u8; N] {
        core::array::from_fn(|_| (self.draw() >> 56) as u8)
    }

    pub fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len() as u64) as usize]
    }
}

/// What a stack did, in order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Did {
    Frame(Vec<u8>),
    Datagram(Session, u16, Headers),
    GivenUp(Session, u16),
    Deliver(Session, Got),
    Keep(Keep),
    Log(Line),
}

/// A datagram that a client got.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Got {
    pub remote: Ipv6Addr,
    pub remote_port: u16,
    pub local: Ipv6Addr,
    pub data: Vec<u8>,
}

#[derive(Default)]
struct Recorder(Vec<Did>);

impl Out for Recorder {
    fn frame(&mut self, frame: &[u8]) {
        self.0.push(Did::Frame(frame.to_vec()));
    }
    fn datagram(&mut self, session: Session, slot: u16, headers: &Headers) {
        self.0.push(Did::Datagram(session, slot, *headers));
    }
    fn given_up(&mut self, session: Session, slot: u16) {
        self.0.push(Did::GivenUp(session, slot));
    }
    fn deliver(&mut self, session: Session, d: &Inbound<'_>) {
        let got = Got {
            remote: d.remote,
            remote_port: d.remote_port,
            local: d.local,
            data: d.data.to_vec(),
        };
        self.0.push(Did::Deliver(session, got));
    }
    fn keep(&mut self, keep: &Keep) {
        self.0.push(Did::Keep(keep.clone()));
    }
    fn log(&mut self, line: Line) {
        self.0.push(Did::Log(line));
    }
}

/// The parts of a frame that a watcher needs, read at fixed places. The
/// packet is what follows the IPv6 header.
#[derive(Clone, Copy, Debug)]
pub struct Seen<'a> {
    pub to: Mac,
    pub from: Mac,
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    /// The number of ICMPv6's message, or None for UDP.
    pub kind: Option<u8>,
    pub packet: &'a [u8],
}

impl<'a> Seen<'a> {
    /// Reads a frame that the stack wrote. It panics if that isn't one with
    /// right lengths and a right checksum.
    pub fn new(frame: &'a [u8]) -> Self {
        let ip = |at: usize| {
            let octets: [u8; 16] = frame[at..at + 16].try_into().unwrap();
            Ipv6Addr::from(octets)
        };
        let (source, destination) = (ip(22), ip(38));
        assert_eq!(frame[12..14], [0x86, 0xdd]);
        assert_eq!(frame[14] >> 4, 6);
        let length = usize::from(u16::from_be_bytes([frame[18], frame[19]]));
        assert_eq!(frame.len(), 54 + length, "a frame's length");
        let (mut next, mut packet) = (frame[20], &frame[54..]);
        if next == 0 {
            (next, packet) = (packet[0], &packet[8..]);
        }
        assert_eq!(
            checksum(source, destination, next, packet),
            0,
            "a checksum of the stack's"
        );
        Self {
            to: Mac(frame[..6].try_into().unwrap()),
            from: Mac(frame[6..12].try_into().unwrap()),
            source,
            destination,
            kind: (next == 58).then(|| packet[0]),
            packet,
        }
    }

    /// The target of a neighbor's message.
    pub fn target(&self) -> Ipv6Addr {
        let octets: [u8; 16] = self.packet[8..24].try_into().unwrap();
        Ipv6Addr::from(octets)
    }

    /// The records of a listener's report: each one's kind and group.
    pub fn records(&self) -> Vec<(u8, Ipv6Addr)> {
        let records = self.packet[8..].as_chunks::<20>().0.iter();
        let all: Vec<_> = records
            .map(|r| {
                let group: [u8; 16] = r[4..].try_into().unwrap();
                (r[0], Ipv6Addr::from(group))
            })
            .collect();
        assert_eq!(all.len(), usize::from(self.packet[7]), "a report's length");
        all
    }

    /// Whether it is a probe for a duplicate.
    pub fn is_probe(&self) -> bool {
        self.kind == Some(135) && self.source.is_unspecified()
    }
}

/// The first 64 bits.
fn network(ip: &Ipv6Addr) -> [u8; 8] {
    ip.octets()[..8].try_into().unwrap()
}

/// A check for duplicates that went out.
#[derive(Clone, Debug)]
struct Probe {
    at: u64,
    nonce: Vec<u8>,
    /// Another node objected before the address was in use.
    spoiled: bool,
}

/// At most `most` in any stretch of `within`.
#[derive(Clone, Debug)]
struct Rate {
    what: &'static str,
    most: usize,
    within: u64,
    times: VecDeque<u64>,
}

impl Rate {
    fn new(what: &'static str, most: usize, within: u64) -> Self {
        let times = VecDeque::new();
        Self {
            what,
            most,
            within,
            times,
        }
    }

    fn count(&mut self, now: u64) {
        while self.times.front().is_some_and(|t| t + self.within <= now) {
            self.times.pop_front();
        }
        self.times.push_back(now);
        assert!(self.times.len() <= self.most, "too many {}", self.what);
    }
}

/// All that [`Stack::generation`] speaks for.
#[derive(PartialEq, Eq, Debug)]
struct Shown {
    up: bool,
    max_payload: usize,
    addresses: Vec<(Ipv6Addr, AddressState)>,
    dns_servers: Vec<Ipv6Addr>,
}

impl Shown {
    fn of(stack: &Stack) -> Self {
        Self {
            up: stack.is_up(),
            max_payload: stack.max_payload(),
            addresses: stack.addresses().collect(),
            dns_servers: stack.dns_servers().collect(),
        }
    }
}

/// A stack, and what is known of it from the outside.
pub struct Watched {
    pub stack: Stack,
    /// The last call's time.
    pub now: u64,
    /// What [`Stack::next`] gave after the last call. A model asks for it
    /// many times.
    pub next: Option<u64>,
    /// Counts in a second.
    pub second: u64,
    pub mac: Mac,
    /// The card and the longest frame, while the link is up.
    link: Option<(Mac, usize)>,
    rng: Rng,
    /// The generation after the last call, and what it stood for.
    shown: (u64, Shown),
    /// What the last call did.
    pub did: Vec<Did>,
    /// Whole frames that it sent, datagrams among them, until somebody
    /// takes them.
    pub frames: Vec<Vec<u8>>,
    /// Datagrams that it delivered, until somebody takes them.
    pub got: Vec<Got>,
    /// The same for the time's two sessions.
    #[cfg(feature = "time-flows")]
    pub got_time: Vec<(Session, Got)>,
    /// Every line since the start.
    pub lines: Vec<Line>,
    /// How many datagrams waited, and how many of those were given up.
    pub parked: u64,
    pub given_up: u64,
    /// The data in each slot in use.
    slots: BTreeMap<u16, (Session, Vec<u8>)>,
    slot: u16,
    probes: BTreeMap<Ipv6Addr, Probe>,
    claims: BTreeMap<Ipv6Addr, u64>,
    /// Everything that our own traffic was for.
    called: BTreeSet<Ipv6Addr>,
    /// Neighbors that said where they are.
    answered: BTreeSet<Ipv6Addr>,
    /// The routers after the call before. A late server may ask one, and
    /// remove it in the same call since its announcement is over too.
    routers: Vec<Ipv6Addr>,
    /// Our addresses in use whose groups somebody asked about, and by when
    /// a report must name them.
    queried: BTreeMap<Ipv6Addr, u64>,
    fixed: Option<Ipv6Addr>,
    /// The earliest time at which the address in each announced prefix may
    /// end.
    ends: BTreeMap<[u8; 8], u64>,
    /// The addresses in announced prefixes after the call before, and which
    /// of them were in use.
    announced: Vec<(Ipv6Addr, bool)>,
    /// The leased address after the call before, if it was in use.
    leased: Option<Ipv6Addr>,
    /// What this call's frame claims, and how many prefixes it announces.
    claimed: Option<Ipv6Addr>,
    offered: usize,
    named: Vec<[u8; 8]>,
    asked: Rate,
    asked_new: Rate,
    advertised: Rate,
    echoed: Rate,
    logged: Rate,
    /// What it asked DHCPv6's servers, and when.
    pub questions: Vec<(u64, Question)>,
    /// Where the last exchange starts in them, and how many there were when the
    /// link came up.
    exchange: usize,
    since_up: usize,
    /// The node may give itself another name in its next question: the link is
    /// new, or a router failed since the last name, so that this may be another
    /// network.
    may_rename: bool,
    questioned: Rate,
    /// The addresses that a server gave since the link came up, and when each
    /// ends at the latest.
    granted: BTreeMap<Ipv6Addr, u64>,
}

/// The test client's role, and the network server's.
pub const ROLE: u32 = 1;
/// The session that every test uses.
pub const SESSION: Session = 7;
/// The sessions of the time's datagrams and of its segments, with their roles.
/// Only inputs of `net-stack` have them.
#[cfg(feature = "time-flows")]
pub const TIME: [(u32, Session); 2] = [(4, 8), (5, 9)];

impl Watched {
    /// A stack with one open flow, and no link.
    pub fn new(config: Config, keep: Option<Keep>, mac: Mac, seed: u64) -> Self {
        let mut rng = Rng::seeded(seed);
        let mut stack = Stack::new(config, keep, &rng.octets());
        assert!(stack.open(Some(ROLE), SESSION).is_some());
        let second = config.counts;
        let shown = (stack.generation(), Shown::of(&stack));
        Self {
            stack,
            shown,
            now: 0,
            next: None,
            second,
            mac,
            link: None,
            rng,
            did: Vec::new(),
            frames: Vec::new(),
            got: Vec::new(),
            #[cfg(feature = "time-flows")]
            got_time: Vec::new(),
            lines: Vec::new(),
            parked: 0,
            given_up: 0,
            slots: BTreeMap::new(),
            slot: 0,
            probes: BTreeMap::new(),
            claims: BTreeMap::new(),
            called: BTreeSet::new(),
            answered: BTreeSet::new(),
            routers: Vec::new(),
            queried: BTreeMap::new(),
            fixed: config.address.map(|(ip, _)| ip),
            ends: BTreeMap::new(),
            announced: Vec::new(),
            leased: None,
            claimed: None,
            offered: 0,
            named: Vec::new(),
            asked: Rate::new(
                "solicitations",
                2 * SOLICITATIONS + SOLICITATIONS_NEW_ROUTERS,
                second,
            ),
            asked_new: Rate::new("solicitations for new ones", SOLICITATIONS, second),
            advertised: Rate::new("answers", ANSWERS + ANSWERS_KNOWN, second),
            echoed: Rate::new("echo replies", ECHOES, second),
            logged: Rate::new("lines", LINES, 60 * second),
            questions: Vec::new(),
            exchange: 0,
            since_up: 0,
            may_rename: true,
            // The limit of ADR 0089, rule 2, written out here.
            questioned: Rate::new("DHCPv6 messages", 20, 20 * second),
            granted: BTreeMap::new(),
        }
    }

    /// The link comes up at `now`, with a longest frame of 1,514 octets.
    pub fn up(&mut self, now: u64) {
        self.link(true, 1514, now);
    }

    /// The driver's news. A change starts every address over, and the same
    /// news again changes nothing.
    pub fn link(&mut self, up: bool, max_frame: usize, now: u64) {
        self.now = now;
        let before: Vec<_> = self.stack.addresses().collect();
        let fits = max_frame >= 1294 && self.mac.is_card();
        let link = (up && fits).then_some((self.mac, max_frame.min(1514)));
        let changed = link != self.link;
        self.link = link;
        if changed {
            self.probes.clear();
            self.claims.clear();
            self.answered.clear();
            self.queried.clear();
            self.ends.clear();
            self.announced.clear();
            self.granted.clear();
            self.since_up = self.questions.len();
            self.may_rename = true;
        }
        let mut out = Recorder::default();
        self.stack.link(up, self.mac, max_frame, now, &mut out);
        self.after(out);
        assert_eq!(self.stack.is_up(), link.is_some());
        if changed {
            let tentative = |(_, s)| s == AddressState::Tentative;
            assert!(self.stack.addresses().all(tentative));
        } else {
            assert!(self.stack.addresses().eq(before));
        }
    }

    /// Whether the stack uses an address.
    pub fn uses(&self, ip: Ipv6Addr) -> bool {
        self.used().any(|used| used == ip)
    }

    /// The addresses in use, the link-local one first.
    pub fn used(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        let all = self.stack.addresses();
        all.filter(|(_, s)| matches!(s, AddressState::Preferred | AddressState::Deprecated))
            .map(|(ip, _)| ip)
    }

    /// The link-local address, once it is in use.
    pub fn link_local(&self) -> Option<Ipv6Addr> {
        self.used().find(|ip| ip.is_unicast_link_local())
    }

    /// The address in the 64-bit prefix of `ip`, once it is in use.
    pub fn address_in(&self, ip: Ipv6Addr) -> Option<Ipv6Addr> {
        self.used()
            .find(|own| own.segments()[..4] == ip.segments()[..4])
    }

    /// One frame from the wire. A claim must be answered as RFC 4862 and
    /// ADR 0089, rule 12 say.
    pub fn frame(&mut self, frame: &[u8], now: u64) {
        self.now = now;
        let mut addresses = Vec::new();
        for (ip, state) in self.stack.addresses() {
            if state != AddressState::Failed {
                let tentative = state == AddressState::Tentative;
                addresses.push(Address { ip, tentative });
            }
        }
        let local = Local {
            mac: self.mac,
            max_frame: self.link.map_or(1514, |(_, longest)| longest),
            addresses: &addresses,
        };
        let up = self.stack.is_up();
        let received = receive(frame, &local).ok().filter(|_| up);
        // The address that somebody claims, and if it was in use.
        let mut claim = None;
        match received.map(|r| (r.source, r.mac, r.message)) {
            Some((source, _, Message::Solicitation(s))) if source.is_unspecified() => {
                let ours = self.probes.get(&s.target).map(|p| p.nonce.as_slice());
                if s.nonce.is_none() || s.nonce != ours {
                    claim = Some((s.target, false));
                }
            }
            Some((_, mac, Message::Advertisement(a))) => {
                if !addresses.iter().any(|own| own.ip == a.target) {
                    self.answered.insert(a.target);
                } else if mac != self.mac || a.link.is_some_and(|l| l != self.mac) {
                    claim = Some((a.target, true));
                }
            }
            Some((_, _, Message::Query(q))) => {
                let most = u64::from(q.max_delay) * self.second;
                let most = most.div_ceil(1000).min(ANSWER_WITHIN * self.second);
                // An answer may wait until a second after the last one.
                let by = now + most.max(self.second);
                let used: Vec<_> = self.used().collect();
                for ip in used {
                    if q.group.is_none_or(|g| g == group_of(ip)) {
                        let old = self.queried.entry(ip).or_insert(by);
                        *old = by.min(*old);
                    }
                }
            }
            Some((_, _, Message::Router(r))) => {
                for option in r.options {
                    if let NdOption::Prefix(p) = option
                        && p.autonomous
                    {
                        self.offered += 1;
                        self.offers(p.prefix.address(), p.valid);
                    }
                }
            }
            Some((_, _, Message::Datagram(d))) if d.destination_port == 546 => {
                self.answers(d.data);
            }
            _ => {}
        }
        self.claimed = claim.map(|(ip, _)| ip);
        let used = claim.is_some_and(|(ip, _)| self.uses(ip));
        if let Some((ip, _)) = claim
            && !used
            && let Some(probe) = self.probes.get_mut(&ip)
        {
            probe.spoiled = true;
        }
        let mut out = Recorder::default();
        self.stack.frame(frame, now, &mut out);
        // The defense of an address isn't counted among the answers.
        let mut defense = None;
        if let Some((ip, true)) = claim
            && used
        {
            let lately = |at: u64| now < at + DEFEND_FOR * self.second;
            if self.claims.remove(&ip).is_some_and(lately) {
                assert!(!self.uses(ip), "{ip} is kept after a second claim");
            } else {
                assert!(self.uses(ip), "{ip} is given up after one claim");
                self.claims.insert(ip, now);
                let frames = out.0.iter().filter(|d| matches!(d, Did::Frame(_)));
                assert_eq!(frames.count(), 1, "{ip} is defended once");
                defense = Some(ip);
            }
        }
        self.after_with(out, defense);
    }

    /// Sends `data`, and gives its slot. A slot that is refused is free
    /// again.
    pub fn send(&mut self, d: &Outbound, data: &[u8], now: u64) -> (u16, Sent) {
        self.called.insert(d.remote);
        self.send_as(SESSION, d, data, now)
    }

    /// The same as another session, for strangers. **It makes no entry for a
    /// neighbor that is no name server's.**
    #[cfg(feature = "time-flows")]
    pub fn send_time(
        &mut self,
        session: Session,
        d: &Outbound,
        data: &[u8],
        now: u64,
    ) -> (u16, Sent) {
        if self.stack.dns_servers().any(|ip| ip == d.remote) {
            self.called.insert(d.remote);
        }
        self.send_as(session, d, data, now)
    }

    fn send_as(&mut self, session: Session, d: &Outbound, data: &[u8], now: u64) -> (u16, Sent) {
        self.now = now;
        // Fewer wait than there are slots, so this ends.
        loop {
            self.slot = self.slot.wrapping_add(1);
            if !self.slots.contains_key(&self.slot) {
                break;
            }
        }
        let slot = self.slot;
        let d = Outbound {
            slot,
            length: data.len() as u16,
            ..*d
        };
        self.slots.insert(slot, (session, data.to_vec()));
        let mut out = Recorder::default();
        let sent = self.stack.send(session, &d, now, &mut out);
        let went = out
            .0
            .iter()
            .any(|d| matches!(d, Did::Datagram(_, s, _) if s == &slot));
        assert_eq!(went, sent == Sent::Out, "{sent:?}");
        if let Sent::Refused(_) = sent {
            self.slots.remove(&slot);
        }
        self.after(out);
        assert_eq!(sent == Sent::Parked, self.slots.contains_key(&slot));
        self.parked += u64::from(sent == Sent::Parked);
        (slot, sent)
    }

    /// Sends one octet to `remote`, port 51515, as a peer that we call.
    pub fn call(&mut self, remote: Ipv6Addr, now: u64) -> Sent {
        self.send(&to(remote), b"x", now).1
    }

    /// The client goes away, and its slots with it. A new one may come at
    /// once.
    pub fn close(&mut self, again: bool) {
        self.stack.close(SESSION);
        self.slots.retain(|_, (of, _)| *of != SESSION);
        if again {
            assert!(self.stack.open(Some(ROLE), SESSION).is_some());
        }
        self.stack.audit().unwrap();
    }

    /// One of the time's flows opens, or opens again with another port.
    #[cfg(feature = "time-flows")]
    pub fn open_time(&mut self, (role, session): (u32, Session)) {
        let random = self.rng.octets();
        let port = self.stack.flow_port(session);
        assert!(
            self.stack
                .open_random(Some(role), session, &random)
                .is_some()
        );
        let new = self.stack.flow_port(session).expect("it is open");
        assert!(new >= 49152 && Some(new) != port, "{new} after {port:?}");
        self.slots.retain(|_, (of, _)| *of != session);
        self.stack.audit().unwrap();
    }

    /// How many slots still wait.
    pub fn waiting(&self) -> usize {
        self.slots.len()
    }

    /// Whether a slot still waits.
    pub fn waits(&self, slot: u16) -> bool {
        self.slots.contains_key(&slot)
    }

    /// Serves every timer that is due.
    pub fn tick(&mut self, now: u64) {
        self.now = now;
        for call in 1.. {
            // Fewer than 160 timers can be due at one time.
            assert!(call <= 20, "the timers of one time don't end");
            let mut out = Recorder::default();
            let random = self.rng.octets();
            let before = self.routers.clone();
            let held = self.stack.counts().lines_held;
            let more = self.stack.tick(now, &random, &mut out);
            self.after(out);
            // A frame that says goodbye doesn't count. A fixed gateway stays, and
            // only a line says that it failed, unless there were too many.
            let gone = |ip: &Ipv6Addr| {
                let line = Did::Log(Line::RouterGone(*ip));
                !self.routers.contains(ip) || self.did.contains(&line)
            };
            let hidden = self.stack.gateway().is_some() && self.stack.counts().lines_held > held;
            self.may_rename |= hidden || before.iter().any(gone);
            let next = self.next;
            assert_eq!(more, next.is_some_and(|at| at <= now), "{next:?} at {now}");
            if !more {
                break;
            }
        }
        // An address that is gone has no group.
        let used: Vec<_> = self.used().collect();
        self.queried.retain(|ip, _| used.contains(ip));
        for (ip, by) in &self.queried {
            assert!(*by > now, "no report of {ip}'s group by {by}, now {now}");
        }
        if let Some((ip, _)) = self.stack.leased() {
            assert!(self.granted[&ip] > now, "{ip} is kept after its lease");
        }
    }

    /// Somebody announces a prefix with a valid lifetime. RFC 4862, section
    /// 5.5.3 says when the address in it may end. The stack may ignore an
    /// announcement, so this keeps the earlier of what was and what is.
    fn offers(&mut self, prefix: &Ipv6Addr, valid: u32) {
        let end = self.now + u64::from(valid.min(PREFIX_LIFETIME_MAX)) * self.second;
        let two_hours = self.now + u64::from(TWO_HOURS) * self.second;
        let prefix = network(prefix);
        let there = self.announced.iter().any(|(ip, _)| network(ip) == prefix);
        // Nothing is there before the first one that counts. One frame may name
        // a prefix twice, and the stack may ignore either.
        let twice = self.named.contains(&prefix);
        self.named.push(prefix);
        let old = self.ends.get(&prefix).copied();
        let new = match old.filter(|_| there) {
            None if twice => old.map_or(end, |old| end.min(old)),
            Some(old) if end > two_hours || end > old => end.min(old),
            Some(old) => old.min(two_hours),
            None => end,
        };
        // One announcement can push an address out of a full table and bring it
        // back, and then its time is a new one's.
        let full = self.announced.len() + self.offered > ANNOUNCED;
        let new = if full { new.min(end) } else { new };
        self.ends.insert(prefix, new);
    }

    /// No announcement ends an address before its time, unless the table of
    /// them was full.
    fn check_ends(&mut self) {
        let all: Vec<_> = self.stack.addresses().collect();
        let leased = self.stack.leased().map(|(ip, _)| ip);
        let all = all
            .into_iter()
            .filter(|(ip, _)| !ip.is_unicast_link_local() && Some(*ip) != self.fixed)
            .filter(|(ip, _)| Some(*ip) != leased)
            .map(|(ip, _)| (ip, self.uses(ip)))
            .collect();
        let before = core::mem::replace(&mut self.announced, all);
        let (claimed, offered) = (self.claimed.take(), core::mem::take(&mut self.offered));
        self.named.clear();
        if before.len() + offered > ANNOUNCED {
            return;
        }
        for (ip, used) in before {
            let there = self.announced.iter().any(|(now, _)| *now == ip);
            if used && !there && claimed != Some(ip) {
                let end = self.ends.get(&network(&ip));
                assert!(
                    end.is_some_and(|end| *end <= self.now),
                    "{ip} ended at {}, before {end:?}",
                    self.now
                );
            }
        }
    }

    /// The question that a server's message can answer.
    pub fn asked(&self) -> Option<&Question> {
        self.questions.get(self.since_up..)?.last().map(|(_, q)| q)
    }

    /// A message for DHCPv6's port: keeps what it gives. The stack may have
    /// had another answer before, so of two ends the later one counts.
    fn answers(&mut self, octets: &[u8]) {
        let open = self.asked().map(Question::exchange);
        let Ok(a) = read_answer(open.as_ref(), octets) else {
            return;
        };
        let gives = matches!(self.asked().map(|q| q.kind), Some(3 | 5 | 6));
        if !gives || a.status.0 != 0 || a.group.is_none_or(|g| g.status.0 != 0) {
            return;
        }
        for g in a.group.iter().flat_map(|g| g.grants.iter().flatten()) {
            let end = self.now + u64::from(g.valid.min(7 * 86_400)) * self.second;
            let old = self.granted.entry(g.address).or_insert(end);
            *old = end.max(*old);
        }
    }

    /// A question to DHCPv6's servers went out.
    fn questions(&mut self, seen: &Seen<'_>) {
        let group = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
        assert_eq!((seen.destination, seen.to), (group, group_mac(group)));
        assert_eq!(seen.packet[..4], [2, 34, 2, 35], "its ports");
        assert_eq!(Some(seen.source), self.link_local(), "where it is from");
        self.questioned.count(self.now);
        let q = read_sent(&seen.packet[8..]);

        let (before, exchange) = self.questions.split_at(self.exchange);
        // Two numbers of 24 bits can be the same by chance, so the time that a
        // message names tells an exchange's later ones from a first one.
        if q.elapsed != 0 {
            assert!(self.exchange >= self.since_up, "it goes on on a new link");
            let (first, one) = exchange.first().expect("an exchange");
            let since = u128::from(self.now - first) * 100 / u128::from(self.second);
            let elapsed = u16::try_from(since).unwrap_or(u16::MAX);
            let same = Question {
                elapsed,
                ..one.clone()
            };
            assert_eq!(q, same, "one number for two questions");
            let last = exchange.last().unwrap().0;
            assert!(self.now >= last + self.second * 9 / 10, "it asks too fast");
            assert!(
                !matches!(q.kind, 3 | 9) || exchange.len() < 4,
                "it asks one server too often"
            );
        } else {
            let last = [before.last(), exchange.last()];
            let same = last.map(|l| l.is_some_and(|(_, l)| l.transaction == q.transaction));
            assert_ne!(same, [true; 2], "three exchanges with one number");
            self.exchange = self.questions.len();
        }
        // One name while the link is up and its routers are there, and never the
        // card's.
        if let Some(name) = &q.client {
            assert!(!name.windows(6).any(|w| w == self.mac.0));
            let mut names = self.questions.iter().rev();
            let last = names.find_map(|(_, q)| q.client.as_ref());
            if last != Some(name) {
                assert!(self.may_rename, "two names on one network");
                self.may_rename = false;
            }
        }
        self.questions.push((self.now, q));
    }

    /// Goes to `until`, and serves each timer at its time.
    pub fn run(&mut self, until: u64) {
        for step in 0.. {
            assert!(step < 2000, "too many timers before {until}");
            match self.stack.next() {
                Some(at) if at <= until => self.tick(at.max(self.now)),
                _ => break,
            }
        }
        self.now = until;
    }

    fn after(&mut self, out: Recorder) {
        self.after_with(out, None);
    }

    /// Checks what a call did, and how it left the stack.
    fn after_with(&mut self, out: Recorder, defense: Option<Ipv6Addr>) {
        let sent = out.0.iter().filter(|d| matches!(d, Did::Frame(_))).count();
        assert!(sent <= 2 * TIMERS, "{sent} frames in one call");
        for did in out.0.iter() {
            match did {
                Did::Frame(frame) => {
                    self.sent(frame, defense);
                    self.frames.push(frame.clone());
                }
                Did::Datagram(session, slot, headers) => {
                    let (of, data) = self.slots.remove(slot).expect("a slot is sent twice");
                    assert_eq!(of, *session);
                    let mut frame = [0; 1514];
                    let n = headers.write(&mut frame, &data).unwrap();
                    #[cfg(feature = "time-flows")]
                    self.is_the_flows(*session, &frame[..n], &data);
                    self.sent(&frame[..n], None);
                    self.frames.push(frame[..n].to_vec());
                }
                Did::GivenUp(session, slot) => {
                    let (of, _) = self.slots.remove(slot).expect("a slot is given up twice");
                    self.given_up += 1;
                    assert_eq!(of, *session);
                }
                Did::Deliver(session, got) => {
                    assert!(self.uses(got.local));
                    #[cfg(feature = "time-flows")]
                    if *session != SESSION {
                        self.got_time.push((*session, got.clone()));
                        continue;
                    }
                    assert_eq!(*session, SESSION);
                    self.got.push(got.clone());
                }
                Did::Keep(keep) => {
                    assert_eq!(keep, self.stack.keep());
                    assert_eq!(Keep::read(&keep.write()).as_ref(), Some(keep));
                }
                Did::Log(line) => {
                    self.logged.count(self.now);
                    self.lines.push(*line);
                }
            }
        }
        self.did = out.0;
        assert!(self.slots.len() <= WAITING, "too many datagrams wait");
        self.stack.audit().unwrap();
        // A client looks again only when the generation went up.
        let shown = (self.stack.generation(), Shown::of(&self.stack));
        let up = shown.0 > self.shown.0;
        assert!(
            up || shown == self.shown,
            "{:?}, and now {shown:?}",
            self.shown
        );
        self.shown = shown;

        assert!(self.stack.addresses().count() <= ADDRESSES);
        if let Some((ip, _)) = self.stack.leased() {
            assert!(self.granted.contains_key(&ip), "nobody gave {ip}");
            assert!(self.stack.addresses().any(|(own, _)| own == ip));
        }
        let used: Vec<_> = self.used().collect();
        for ip in &used {
            self.is_checked(*ip);
        }
        // An address that went and came back starts over.
        self.claims.retain(|ip, _| used.contains(ip));
        let routers: Vec<_> = self.stack.routers().collect();
        assert!(routers.len() <= ROUTERS);
        assert!(self.stack.neighbors().count() <= NEIGHBORS);
        for (ip, _) in self.stack.neighbors() {
            assert!(
                self.called.contains(&ip) || routers.contains(&ip),
                "the wire made an entry for {ip}"
            );
        }
        for ip in &routers {
            assert!(ip.is_unicast_link_local() || self.stack.gateway() == Some(*ip));
        }
        self.routers = routers;
        self.next = self.stack.next();
        let leased = self.stack.leased().map(|(ip, _)| ip);
        self.leased = leased.filter(|ip| self.uses(*ip));
        self.check_ends();
    }

    /// What goes out for one of the time's flows has its port, and is a
    /// segment to the one port there exactly if it is the segments' flow. The
    /// rest is as the client wrote it.
    #[cfg(feature = "time-flows")]
    fn is_the_flows(&self, session: Session, frame: &[u8], data: &[u8]) {
        let (next, packet) = (frame[20], &frame[54..]);
        let port = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
        assert_eq!(Some(port(0)), self.stack.flow_port(session));
        if session != TIME[1].1 {
            assert_eq!((next, &packet[8..]), (17, data));
            return;
        }
        assert_eq!((next, port(2)), (6, 4460));
        assert_eq!(packet[4..16], data[4..16]);
        assert_eq!(packet[18..], data[18..]);
    }

    /// An address may be used: a probe went out for it, a second passed, and
    /// nobody objected.
    fn is_checked(&self, ip: Ipv6Addr) {
        let probe = self.probes.get(&ip);
        let probe = probe.unwrap_or_else(|| panic!("{ip} is used with no check"));
        assert!(!probe.spoiled, "{ip} is used, and somebody objected");
        assert!(self.now >= probe.at + self.second, "{ip} is used too soon");
    }

    /// A frame went out.
    fn sent(&mut self, frame: &[u8], defense: Option<Ipv6Addr>) {
        let seen = Seen::new(frame);
        assert_eq!(seen.from, self.mac);
        assert!(seen.to != self.mac);
        if seen.source.is_unspecified() {
            assert!(
                matches!(seen.kind, Some(133 | 135 | 143)),
                "{:?} from ::",
                seen.kind
            );
        } else {
            self.is_checked(seen.source);
            // An announcement that ends a router may send a datagram on, and
            // then push the address out that it came from.
            let had = self.offered > 0 && self.announced.contains(&(seen.source, true));
            // So may a router's failure, which can also end a lease before its
            // time.
            let lasts = |ip| self.granted.get(&ip).is_some_and(|end| *end > self.now);
            let had = had || self.leased == Some(seen.source) && lasts(seen.source);
            assert!(self.uses(seen.source) || had, "from {}", seen.source);
        }
        match seen.kind {
            Some(135) if seen.is_probe() => {
                let ip = seen.target();
                assert_eq!(seen.destination, group_of(ip));
                assert_eq!(seen.packet[24..26], [14, 1], "a probe with no nonce");
                let probe = Probe {
                    at: self.now,
                    nonce: seen.packet[26..32].to_vec(),
                    spoiled: false,
                };
                self.probes.insert(ip, probe);
            }
            Some(135) => {
                let ip = seen.target();
                self.asked.count(self.now);
                let now = self.stack.routers().any(|r| r == ip);
                let router = now || self.routers.contains(&ip);
                if !router && !self.answered.contains(&ip) {
                    self.asked_new.count(self.now);
                }
            }
            Some(136) => {
                self.is_checked(seen.target());
                if defense != Some(seen.target()) {
                    self.advertised.count(self.now);
                }
            }
            Some(129) => self.echoed.count(self.now),
            Some(133) => {}
            Some(143) => {
                for (kind, group) in seen.records() {
                    if kind == 2 {
                        self.queried.retain(|ip, _| group_of(*ip) != group);
                    }
                }
            }
            Some(kind) => panic!("it sent {kind}"),
            None if seen.packet[..2] == [2, 34] => self.questions(&seen),
            None => {}
        }
    }
}

/// A datagram to a peer that we call, on port 51515.
pub fn to(remote: Ipv6Addr) -> Outbound {
    Outbound {
        slot: 0,
        length: 0,
        remote,
        remote_port: 51515,
        local: Ipv6Addr::UNSPECIFIED,
        ecn: 0,
        unproved: false,
    }
}

/// A datagram to somebody whose address nobody has checked.
pub fn to_stranger(remote: Ipv6Addr) -> Outbound {
    Outbound {
        unproved: true,
        ..to(remote)
    }
}

/// The answer that no client expects: for matching in tests.
pub const UNREACHABLE: Sent = Sent::Refused(Refused::Unreachable);
