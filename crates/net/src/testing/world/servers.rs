// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The model's DHCPv6 servers: one or two honest ones beside router 1, and what the
//! attacker sends in a server's place.

extern crate alloc;

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::net::Ipv6Addr;

use super::{ATTACKER, FIXED, Kind, Trick, World, router_ip};
use crate::{
    Mac, Prefix,
    stack::{AddressState, Line},
    testing::{
        dhcp::{
            self, SERVER, SERVER_2, Sent as Question, address, answers, group, message,
            name_servers, number, option, read_sent, status,
        },
        group_mac, neighbor,
        watch::Watched,
        {Frame, NODES, group_of, link_option},
    },
};

/// Every DHCPv6 server on the link.
pub(super) const SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
/// The honest servers, at router 1's card, and their names.
const HONEST: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xd, 1),
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xd, 2),
];
const NAMES: [&[u8]; 2] = [&SERVER, b"\0\x01second"];
/// The attacker's.
const ROGUE: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0xbad, 0xd, 1);
/// An honest server's leases, in seconds: T1, T2, preferred and valid. They
/// are short, so that a run of two minutes has renewals.
const TIMES: [u32; 4] = [30, 60, 90, 120];
/// How soon a node has an address when nobody lies and nothing is lost.
const LEASE_WITHIN: u64 = 10;

/// What router 1 says of DHCPv6.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Says {
    Nothing,
    /// M, and its prefix isn't for addresses of a node's own making.
    Managed,
    /// O.
    Other,
}

/// An honest server's memory.
#[derive(Default)]
struct Server {
    /// The address that each client has.
    leases: BTreeMap<Vec<u8>, Ipv6Addr>,
    /// How many it has given.
    given: u16,
}

/// The honest servers, and what the attacker does in their place.
pub(super) struct Dhcp {
    pub(super) says: Says,
    /// None if router 1 says nothing of DHCPv6, else one or two.
    servers: Vec<Server>,
    /// No trick is a server's.
    pub(super) honest: bool,
    /// None touches the nodes' addresses either.
    safe: bool,
    /// Since when each node should have a lease soon.
    since: [Option<u64>; 2],
    /// What the attacker sent, for each trick.
    sent: BTreeMap<&'static str, u64>,
    names: u32,
}

impl Dhcp {
    pub(super) fn new(says: Says, two: bool, tricks: &[Trick]) -> Self {
        let honest = !tricks.iter().any(|t| t.is_a_servers());
        let touches = |t: &Trick| {
            use Trick::{Changes, HonestRouter, Objections, Replays};
            matches!(t, HonestRouter | Objections | Replays | Changes)
        };
        Self {
            says,
            servers: match says {
                Says::Nothing => Vec::new(),
                _ => (0..1 + usize::from(two))
                    .map(|_| Server::default())
                    .collect(),
            },
            honest,
            safe: honest && !tricks.iter().any(touches),
            since: [None; 2],
            sent: BTreeMap::new(),
            names: 0,
        }
    }
}

impl Trick {
    /// The tricks of a DHCPv6 server, or against its leases.
    pub(super) const SERVERS: [Self; 7] = [
        Self::RogueServer,
        Self::RogueServer,
        Self::ServerFlood,
        Self::ForgedAnswers,
        Self::SilentServer,
        Self::ChangingServers,
        Self::LeaseObjections,
    ];

    pub(super) fn is_a_servers(self) -> bool {
        Self::SERVERS.contains(&self)
    }
}

/// A frame that holds a question to a DHCPv6 server.
pub(super) fn is_question(frame: &[u8]) -> bool {
    frame.len() > 62 && frame[20] == 17 && frame[56..58] == [2, 35] && {
        let to: [u8; 16] = frame[38..54].try_into().unwrap();
        Ipv6Addr::from(to) == SERVERS
    }
}

/// A server's answer with these options after the names of both sides.
fn answer(q: &Question, server: &[u8], options: &[Vec<u8>]) -> Vec<u8> {
    let mut all = vec![option(2, server)];
    all.extend(q.client.as_ref().map(|c| option(1, c)));
    all.extend_from_slice(options);
    message(answers(&q.exchange().question), q.transaction, &all)
}

impl World {
    // ---- The honest one ------------------------------------------------

    /// What the servers at router 1's card make of a question.
    pub(super) fn servers_hear(&mut self, frame: &[u8]) {
        let Some((q, node)) = Self::question(frame) else {
            return;
        };
        for i in 0..self.dhcp.servers.len() {
            self.server_answers(i, &q, node);
        }
    }

    fn server_answers(&mut self, i: usize, q: &Question, node: (Ipv6Addr, Mac)) {
        let name = NAMES[i];
        let [a, b, c, d, ..] = self.routers[1].prefix.segments();
        let server = &mut self.dhcp.servers[i];
        if q.server.as_ref().is_some_and(|s| *s != name) {
            return;
        }
        let mut options = vec![name_servers(&[Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0x53)])];
        if let Some(client) = q.client.clone() {
            let known = server.leases.get(&client).copied();
            let mut inside = Vec::new();
            match (q.kind, known) {
                (9, _) => {
                    server.leases.remove(&client);
                }
                // Every server hears a Rebind, and this one never gave that.
                (6, None) if i > 0 => return,
                // It has no memory of this one.
                (5 | 6, None) => inside.push(status(3, "")),
                _ => {
                    let [.., preferred, valid] = TIMES;
                    let ip = known.unwrap_or_else(|| {
                        server.given += 1;
                        Ipv6Addr::new(a, b, c, d, 0x1ea5, i as u16, 0, server.given)
                    });
                    server.leases.insert(client, ip);
                    inside.push(address(ip, preferred, valid, &[]));
                    // Another server's address is no good here.
                    if let Some(other) = q.address.filter(|other| *other != ip) {
                        inside.push(address(other, 0, 0, &[]));
                    }
                }
            }
            options.push(group(0, TIMES[0], TIMES[1], &inside));
        }
        let octets = answer(q, name, &options);
        let from = self.routers[1].mac;
        self.transmit(3, dhcp::frame(HONEST[i], from, node, &octets));
    }

    /// A node's question, and where the node is. None for a frame that no node
    /// sent.
    fn question(frame: &[u8]) -> Option<(Question, (Ipv6Addr, Mac))> {
        if !is_question(frame) {
            return None;
        }
        let source: [u8; 16] = frame[22..38].try_into().ok()?;
        let from = Mac(frame[6..12].try_into().ok()?);
        Some((read_sent(&frame[62..]), (source.into(), from)))
    }

    /// In a seed where nobody lies about it and nothing is lost, a node gets an
    /// address soon after its router says that there is one.
    pub(super) fn leases_come(&mut self) {
        let calm = matches!(self.kind, Kind::Calm | Kind::Attack);
        if !calm || !self.dhcp.safe || self.dhcp.says != Says::Managed {
            return;
        }
        for (i, node) in self.nodes.iter().enumerate() {
            let router = node.stack.routers().any(|ip| ip == router_ip(1));
            // With a fixed address, unless that is given up, it needs no other.
            let near = Prefix::slash_64(&FIXED);
            let fixed = |(ip, state)| near.contains(&ip) && state != AddressState::Failed;
            let asks = router
                && self.routers[1].alive
                && node.link_local().is_some()
                && !node.stack.addresses().any(fixed);
            let leased = node.stack.leased();
            let has = leased.is_some_and(|(ip, _)| node.uses(ip));
            let since = &mut self.dhcp.since[i];
            if has || !asks {
                *since = None;
                continue;
            }
            let since = *since.get_or_insert(self.now);
            let late = self.now > since + LEASE_WITHIN * self.second;
            assert!(!late, "node {i} asks for an address since {since}");
        }
    }

    // ---- The attacker's ------------------------------------------------

    fn sends(&mut self, what: &'static str) {
        *self.dhcp.sent.entry(what).or_insert(0) += 1;
    }

    /// An address that only a liar gives, or one of the other node's.
    fn useless(&mut self, node: usize) -> Ipv6Addr {
        let n = self.rng_u16(4);
        match self.rng.chance(20) {
            true => self.address(1 - node),
            false => Ipv6Addr::new(0x2001, 0xdb8, 0xbad, 0xd, 0xd, 0, 0, n + 1),
        }
    }

    fn liars_grant(&mut self, node: usize) -> Vec<u8> {
        let ip = self.useless(node);
        let times = [0, 1, 30, 60, 100, 3600, u32::MAX];
        let mut draw = || *self.rng.pick(&times);
        let (t1, t2, valid) = (draw(), draw(), draw());
        let preferred = *self.rng.pick(&[0, valid, valid, u32::MAX]);
        group(0, t1, t2, &[address(ip, preferred, valid, &[])])
    }

    /// What the attacker answers to a question that it hears.
    pub(super) fn attacker_serves(&mut self, frame: &[u8]) {
        let Some((q, to)) = Self::question(frame) else {
            return;
        };
        let node = usize::from(self.nodes[1].mac == to.1);
        let bad = Ipv6Addr::new(0x2001, 0xdb8, 0xbad, 0, 0, 0, 0, 0x53);
        for trick in self.tricks.clone() {
            // It tells its own questions apart by the name that they are for.
            let (server, options) = match trick {
                Trick::RogueServer => {
                    if q.server.as_ref().is_some_and(|s| *s != SERVER_2) {
                        continue;
                    }
                    self.sends("rogue-answers");
                    let more = [option(7, &[255]), name_servers(&[bad; 3])];
                    (
                        SERVER_2.to_vec(),
                        [&[self.liars_grant(node)], &more[..]].concat(),
                    )
                }
                Trick::SilentServer => {
                    if q.kind != 1 {
                        continue;
                    }
                    self.sends("offers-with-no-grant");
                    let grant = group(0, 0, 0, &[address(self.useless(node), 900, 900, &[])]);
                    (b"\0\x01silent".to_vec(), vec![grant, option(7, &[255])])
                }
                Trick::ChangingServers => {
                    if !matches!(q.kind, 1 | 3) {
                        continue;
                    }
                    self.sends("changing-names");
                    let grant = group(0, 0, 0, &[address(self.useless(node), 900, 900, &[])]);
                    match q.server.clone() {
                        // It offers, and then it says no.
                        Some(server) if server.starts_with(b"\0\x01new") => {
                            (server, vec![status(1, ""), grant])
                        }
                        Some(_) => continue,
                        None => {
                            self.dhcp.names += 1;
                            let name = [&b"\0\x01new"[..], &self.dhcp.names.to_be_bytes()];
                            (name.concat(), vec![grant, option(7, &[255])])
                        }
                    }
                }
                // It hears the number, and speaks in the honest one's name.
                Trick::ForgedAnswers => {
                    self.sends("forged-answers");
                    let grant = match (q.address, self.rng.below(3)) {
                        (Some(ip), 0) => group(0, 0, 0, &[address(ip, 0, 0, &[])]),
                        (_, 1) => group(0, 0, 0, &[status(3, "")]),
                        _ => self.liars_grant(node),
                    };
                    let more = *self.rng.pick(&[60, 86_400]);
                    (SERVER.to_vec(), vec![grant, number(82, more)])
                }
                _ => continue,
            };
            let octets = answer(&q, &server, &options);
            self.transmit(6, dhcp::frame(ROGUE, ATTACKER, to, &octets));
        }
    }

    /// What it sends when nobody asked.
    pub(super) fn servers_trick(&mut self, trick: Trick, node: usize) -> Vec<u8> {
        let mac = self.nodes[node].mac;
        let leased = self.nodes[node].stack.leased();
        if let (Trick::LeaseObjections, Some((ip, _))) = (trick, leased) {
            self.sends("lease-objections");
            let packet = neighbor(136, 0x20, ip, &link_option(2, ATTACKER));
            let frame = Frame::new(NODES, 255, 58, packet).from(ip);
            return frame.with(|f| f.from = ATTACKER).octets();
        }
        let Some(own) = self.nodes[node].link_local() else {
            return self.junk();
        };
        self.sends("flood");
        // A number that nobody drew, or that one had some time.
        let asked = &self.nodes[node].questions;
        let old = (!asked.is_empty()).then(|| self.rng.pick(asked).1.clone());
        let random = self.rng.octets::<40>();
        let octets = match old.filter(|_| self.rng.chance(50)) {
            Some(q) => {
                let grant = self.liars_grant(node);
                answer(&q, &SERVER, &[grant])
            }
            None => [&[*self.rng.pick(&[2, 7, 10, 13])][..], &random].concat(),
        };
        let mut frame = dhcp::frame(ROGUE, ATTACKER, (own, mac), &octets);
        if self.rng.chance(10) {
            // To the group of the address, whatever that is for.
            frame[..6].copy_from_slice(&group_mac(group_of(own)).0);
        }
        frame
    }

    // ---- What a run came to --------------------------------------------

    pub(super) fn dhcp_came_to(&self) -> Vec<(&'static str, u64)> {
        let mut all: Vec<_> = self.dhcp.sent.iter().map(|(k, n)| (*k, *n)).collect();
        for node in &self.nodes {
            let refused = |why: &str| matches!(why, "dhcp-refused" | "dhcp-nothing-usable");
            for (why, n) in node.stack.counts().dhcp.iter() {
                let what = match refused(why.name()) {
                    true => "refused-offers",
                    false => "dropped-answers",
                };
                all.push((what, n.into()));
            }
            let from = |ip| {
                let all = node.lines.iter();
                all.filter(|l| matches!(l, Line::Leased(_, server) if *server == ip))
                    .count() as u64
            };
            let settings =
                node.stack.leased().is_none() && node.stack.dns_servers().next().is_some();
            all.extend([
                ("leases", from(HONEST[0]) + from(HONEST[1])),
                ("second-servers-leases", from(HONEST[1])),
                ("rogue-leases", from(ROGUE)),
                ("settings", settings.into()),
                ("dhcp-questions", node.questions.len() as u64),
            ]);
            all.extend(self.exchanges_of(node));
        }
        all
    }

    /// The renewals that an answer ended, the Declines, and the rests after a
    /// failure.
    fn exchanges_of(&self, node: &Watched) -> [(&'static str, u64); 3] {
        let [mut renewals, mut declines, mut rests] = [0; 3];
        let mut open = false;
        let mut last: Option<(u64, u8)> = None;
        for (at, q) in &node.questions {
            if q.elapsed == 0 {
                match (q.kind, last) {
                    // Another Renew starts only once the one before is over.
                    (5, _) => {
                        renewals += u64::from(open);
                        open = true;
                    }
                    (9, _) => declines += 1,
                    (1, Some((before, 3 | 9))) => {
                        rests += u64::from(*at >= before + 10 * self.second);
                    }
                    _ => {}
                }
                open &= matches!(q.kind, 5);
            }
            last = Some((*at, q.kind));
        }
        [
            ("renewals", renewals),
            ("declines", declines),
            ("rests", rests),
        ]
    }
}
