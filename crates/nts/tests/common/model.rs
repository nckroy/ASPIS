// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Five servers, a name server, the network between them and the node, and
//! the node's time service with its disk in memory. The time is a model's:
//! the world has a true time, and the node a count that drifts.
//!
//! TLS is a stand-in, which hides nothing: frames for the first message, the
//! certificates' span, data and the end. Both sides draw the same keys from
//! the numbers of the first two.

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv6Addr;
use std::rc::Rc;

use aspis_interfaces::aspis::time::control::v1::types::NetworkState;
use aspis_interfaces::aspis::time::v1::types::State;
use aspis_nts::ke::{self, Aead, Way, context, record};
use aspis_nts::round::{
    Broken, FIRST_DELAY, NoWay, NotTaken, Note, Outside, ROUND, TimeService, Tls,
};
use aspis_nts::{dns, ntp};
use aspis_public_cert::servers::{COUNT, Server};
use aspis_public_cert::{Error as BadCertificate, Span, UnixTime, roots};
use aspis_time::Date;
use aspis_time::clock::NotAgreed;

use super::common::{
    Asked, Header, dns_addresses, dns_answer, dns_record, ke_answer, ke_record, labels, ntp_answer,
    ntp_time, pattern,
};
use super::peer::Peer;
use super::time::bench::Bench;
use super::time::{DAY, MS, Rng, S};

pub const NAMES: [&str; COUNT] = ["a.test", "b.test", "c.test", "d.test", "e.test"];

/// Where a server stops answering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stops {
    Never,
    /// The name server knows no address.
    Name,
    Tcp,
    /// Nothing listens.
    Refuses,
    Tls,
    Keys,
    Time,
}

/// What a malicious server does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trick {
    None,
    /// Certificates that aren't good.
    Certificate,
    /// It sends rubbish in place of TLS.
    Rubbish,
    /// It sends octets without end.
    Flood,
    /// Keys for a cipher that wasn't offered.
    Cipher,
    /// An error in place of the keys.
    Error,
    /// Its answers for the time have no good tag.
    Tag,
    /// It says that it has no time.
    Kiss,
    /// It wants no questions at all.
    Deny,
    /// It wants fewer questions: none at all now, or no second one.
    Rate,
    RateLater,
    /// It answers from another address, or another port.
    Stray,
    /// It has the time at an address that the node has no way to.
    Nowhere,
    /// It sends each answer many times.
    Repeats,
    /// It sends the node to an address on its own link.
    Link,
}

pub const TRICKS: [Trick; 14] = [
    Trick::Certificate,
    Trick::Rubbish,
    Trick::Flood,
    Trick::Cipher,
    Trick::Error,
    Trick::Tag,
    Trick::Kiss,
    Trick::Deny,
    Trick::Rate,
    Trick::RateLater,
    Trick::Stray,
    Trick::Nowhere,
    Trick::Repeats,
    Trick::Link,
];

/// One server.
#[derive(Clone, Copy, Debug)]
pub struct Model {
    /// The place of its root in `roots::ALL`.
    pub root: usize,
    /// How far its time is ahead of the true one.
    pub wrong: i128,
    pub stops: Stops,
    pub trick: Trick,
    /// Its certificates are valid from this long before the true time to
    /// this long after it, moved by this.
    pub around: i128,
    pub aead: Aead,
    /// The longest that a packet to it or from it takes.
    pub late: u64,
    /// It has the time at another address: a name, or an address.
    pub elsewhere: u8,
    /// Its name's first address is one that the node has no way to.
    pub detour: bool,
    /// How much longer each of its answers for the time takes, by turns.
    pub slow: [u64; 3],
}

impl Model {
    pub fn honest(root: usize) -> Model {
        Model {
            root,
            wrong: 0,
            stops: Stops::Never,
            trick: Trick::None,
            around: 0,
            aead: Aead::Siv256,
            late: 100 * MS,
            elsewhere: 0,
            detour: false,
            slow: [0; 3],
        }
    }

    /// Whether its time is wrong.
    pub fn lies(&self) -> bool {
        self.wrong != 0
    }
}

/// The list of these servers.
pub fn list(models: &[Model]) -> Vec<Server<'static>> {
    let named = NAMES.iter().zip(models);
    let server = |(name, m): (&&'static str, &Model)| Server {
        name,
        operator: "a test",
        root: roots::ALL[m.root],
    };
    named.map(server).collect()
}

fn address(server: usize, n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, server as u16, 0, 0, 0, 0, n)
}

/// An address of this server that the node has no way to.
fn nowhere(server: usize) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, server as u16, 0xdead, 0, 0, 0, 1)
}

/// The last part of the address that somebody else names for a server.
const FALSE: u16 = 0xbad;

pub const RESOLVERS: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x53),
    Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x54),
];

const HELLO: u8 = 1;
const CERTIFICATE: u8 = 2;
const DATA: u8 = 3;
const CLOSE: u8 = 4;

fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

/// Takes the first whole frame.
fn unframe(from: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
    let len = usize::from(u16::from_be_bytes([*from.get(1)?, *from.get(2)?]));
    let body = from.get(3..3 + len)?.to_vec();
    let kind = from[0];
    from.drain(..3 + len);
    Some((kind, body))
}

/// The key of a connection for one way.
fn key(secret: u64, context: &[u8; 5], len: usize) -> Vec<u8> {
    let way = context
        .iter()
        .fold(secret, |a, b| a.rotate_left(9) ^ u64::from(*b));
    let mut rng = Rng::seeded(way >> 1);
    (0..len).map(|_| rng.next() as u8).collect()
}

/// The client's side of the stand-in for TLS.
pub struct FakeTls {
    ours: u64,
    secret: Option<u64>,
    span: Option<Span>,
    /// To the server, from it, and what it said.
    out: VecDeque<u8>,
    came: Vec<u8>,
    said: VecDeque<u8>,
}

impl FakeTls {
    pub fn new(ours: u64) -> FakeTls {
        FakeTls {
            ours,
            secret: None,
            span: None,
            out: frame(HELLO, &ours.to_be_bytes()).into(),
            came: Vec::new(),
            said: VecDeque::new(),
        }
    }
}

fn number(octets: &[u8]) -> i64 {
    i64::from_be_bytes(octets.try_into().unwrap())
}

impl Tls for FakeTls {
    fn receive(&mut self, octets: &[u8]) -> Result<(), Broken> {
        self.came.extend(octets);
        while let Some((kind, body)) = unframe(&mut self.came) {
            match (kind, body.len()) {
                (CERTIFICATE, 25) if self.span.is_none() => {
                    if body[24] == 0 {
                        return Err(Broken::Certificate(BadCertificate::Span));
                    }
                    self.secret = Some(self.ours ^ number(&body[..8]) as u64);
                    let time = |b: &[u8]| UnixTime::new(number(b)).unwrap();
                    self.span = Span::new(time(&body[8..16]), time(&body[16..24]));
                }
                (DATA, _) if self.span.is_some() => self.said.extend(body),
                (CLOSE, 0) => {}
                _ => return Err(Broken::Protocol),
            }
        }
        Ok(())
    }

    fn send(&mut self, out: &mut [u8]) -> usize {
        let len = self.out.len().min(out.len());
        for (to, from) in out.iter_mut().zip(self.out.drain(..len)) {
            *to = from;
        }
        len
    }

    fn span(&self) -> Option<Span> {
        self.span
    }

    fn export(&mut self, context: &[u8; 5], out: &mut [u8]) -> Result<(), Broken> {
        let secret = self.secret.ok_or(Broken::Protocol)?;
        out.copy_from_slice(&key(secret, context, out.len()));
        Ok(())
    }

    fn write(&mut self, octets: &[u8]) -> Result<(), Broken> {
        self.out.extend(frame(DATA, octets));
        Ok(())
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, Broken> {
        // Small pieces now and then.
        let len = self.said.len().min(out.len()).min(700);
        for (to, from) in out.iter_mut().zip(self.said.drain(..len)) {
            *to = from;
        }
        Ok(len)
    }

    fn close(&mut self) {
        self.out.extend(frame(CLOSE, &[]));
    }
}

/// A packet on its way, or a server that has something to do.
enum Event {
    /// To the node, on this flow.
    Datagram(u64, Ipv6Addr, u16, Vec<u8>),
    Segment(u64, Vec<u8>),
    /// To a server.
    DatagramOut(u64, Ipv6Addr, u16, Vec<u8>),
    SegmentOut(u64, Vec<u8>),
    Tick(u64),
}

/// A connection, as its server sees it.
struct Conn {
    server: usize,
    peer: Peer,
    came: Vec<u8>,
    secret: u64,
    asked: Vec<u8>,
}

/// What the test's world shares: time, and what happened.
pub struct Shared {
    pub bench: Bench,
    pub rng: Rng,
    /// When the machine stood still, and for how long.
    pub pauses: Vec<(u64, u64)>,
    pub notes: Vec<Note>,
    pub states: Vec<NetworkState>,
    /// What was handed in: how far it was wrong, and what came of it.
    pub handed: Vec<(i128, Result<u64, NotTaken>)>,
    /// When the round began, if one is on.
    pub round: Option<u64>,
    /// A pause fell into the round, or into the wait for the stored record
    /// after it. Without a hardware clock nobody sees that before the next
    /// round.
    pub disturbed: bool,
    /// Whether the last result waits for the record.
    pub waits: bool,
    pub longest: u64,
}

impl Shared {
    pub fn now(&self) -> u64 {
        self.bench.now()
    }

    /// The true time at a moment of the count that is past.
    pub fn truth(&self, at: u64) -> i128 {
        let world = &self.bench.world;
        let ago = i128::from(world.count - at);
        let stood = self.pauses.iter().filter(|p| p.0 >= at);
        let stood: i128 = stood.map(|p| i128::from(p.1)).sum();
        world.truth - ago - ago * world.ppm / 1_000_000 - stood
    }

    pub fn pause(&mut self, time: u64) {
        self.bench.world.pause(time);
        self.pauses.push((self.now(), time));
        self.bench.vouched -= i128::from(time);
        self.disturbed |= self.round.is_some() || self.waits;
    }

    fn round_ends(&mut self) {
        if let Some(began) = self.round.take() {
            let took = self.now() - began;
            assert!(took <= ROUND + S, "a round of {took}");
            self.longest = self.longest.max(took);
        }
    }
}

pub type Share = Rc<RefCell<Shared>>;

/// The network, with the servers behind it.
pub struct Net {
    pub s: Share,
    pub models: Vec<Model>,
    pub addressed: bool,
    pub resolvers: usize,
    pub changes: u64,
    /// Whether there are no random numbers, and how often a round wanted
    /// some.
    pub dry: bool,
    pub fresh: u64,
    /// How many packets of 100 are lost.
    pub loses: u64,
    way: Vec<(u64, Event)>,
    /// The flows that are open: their numbers, and the second one's other
    /// end.
    flows: u64,
    datagrams: Option<u64>,
    segments: Option<u64>,
    conns: BTreeMap<u64, Conn>,
    in_datagrams: VecDeque<(Ipv6Addr, u16, Vec<u8>)>,
    in_segments: VecDeque<Vec<u8>>,
    /// The server that is being asked, when each was last sent anything, and
    /// when each one's attempts began.
    asking: Option<usize>,
    /// Whether it has got as far as a connection.
    connected: bool,
    last: Vec<Option<u64>>,
    pub asked: Vec<Vec<u64>>,
    /// How many questions for the time each server got, and how many this
    /// flow brought.
    pub questions: Vec<u64>,
    turn: (u64, usize),
    /// The cookies that were handed in.
    cookies: BTreeSet<Vec<u8>>,
}

impl Net {
    pub fn new(s: &Share, models: &[Model]) -> Net {
        Net {
            s: Rc::clone(s),
            models: models.to_vec(),
            addressed: true,
            resolvers: 1,
            changes: 0,
            dry: false,
            fresh: 0,
            loses: 0,
            way: Vec::new(),
            flows: 0,
            datagrams: None,
            segments: None,
            conns: BTreeMap::new(),
            in_datagrams: VecDeque::new(),
            in_segments: VecDeque::new(),
            asking: None,
            connected: false,
            last: vec![None; models.len()],
            asked: vec![Vec::new(); models.len()],
            questions: vec![0; models.len()],
            turn: (0, 0),
            cookies: BTreeSet::new(),
        }
    }

    fn count(&self) -> u64 {
        self.s.borrow().now()
    }

    /// When the next packet arrives.
    pub fn next(&self) -> u64 {
        self.way.iter().map(|w| w.0).min().unwrap_or(u64::MAX)
    }

    /// Puts a packet on its way, unless it gets lost.
    fn put(&mut self, server: Option<usize>, event: Event) {
        self.put_later(server, event, 0);
    }

    fn put_later(&mut self, server: Option<usize>, event: Event, more: u64) {
        let late = server.map_or(20 * MS, |i| self.models[i].late);
        let mut s = self.s.borrow_mut();
        if s.rng.below(100) >= self.loses {
            let at = s.now() + MS + more + s.rng.below(late);
            self.way.push((at, event));
        }
    }

    /// The node sends something to this server.
    fn to(&mut self, server: usize) {
        self.last[server] = Some(self.count());
    }

    /// Hands over everything that has arrived.
    pub fn deliver(&mut self) {
        loop {
            let now = self.count();
            let first = (0..self.way.len()).min_by_key(|i| self.way[*i].0);
            let Some(first) = first.filter(|i| self.way[*i].0 <= now) else {
                break;
            };
            match self.way.remove(first).1 {
                Event::Datagram(flow, from, port, data) if self.datagrams == Some(flow) => {
                    self.in_datagrams.push_back((from, port, data));
                }
                Event::Segment(flow, data) if self.segments == Some(flow) => {
                    self.in_segments.push_back(data);
                }
                Event::Datagram(..) | Event::Segment(..) => {}
                Event::DatagramOut(flow, to, port, data) => self.answer(flow, to, port, &data),
                Event::SegmentOut(flow, data) => self.serve(flow, &data),
                Event::Tick(flow) => self.speak(flow),
            }
        }
    }

    /// The name servers' and the time servers' answers.
    fn answer(&mut self, flow: u64, to: Ipv6Addr, port: u16, data: &[u8]) {
        if RESOLVERS.contains(&to) {
            assert_eq!(port, dns::PORT);
            if self.s.borrow_mut().rng.one_in(4) {
                // Somebody else is quicker, and knows the question's number.
                let (from, port) = self.stranger(to, port);
                if let Some(answer) = self.resolve(data, true) {
                    self.put(None, Event::Datagram(flow, from, port, answer));
                }
            }
            if let Some(answer) = self.resolve(data, false) {
                self.put(None, Event::Datagram(flow, to, port, answer));
            }
            return;
        }
        let server = usize::from(to.segments()[2]);
        let model = self.models[server];
        if model.stops == Stops::Time {
            return;
        }
        let asked = Asked::read(data);
        assert!(self.cookies.insert(asked.cookie.clone()), "a cookie twice");
        self.questions[server] += 1;
        if self.turn.0 != flow {
            self.turn = (flow, 0);
        }
        let turn = self.turn.1;
        self.turn.1 += 1;
        let secret = u64::from_be_bytes(asked.cookie[..8].try_into().unwrap());
        let aead = model.aead;
        let out = key(secret, &context(aead, Way::Out), aead.key_len());
        assert!(asked.authentic(aead, &out, data));
        let mut back = key(secret, &context(aead, Way::Back), aead.key_len());
        let mut header = {
            let mut s = self.s.borrow_mut();
            // An honest server is off by less than it says.
            let off = s.rng.around(20 * MS);
            Header {
                first: 0x24,
                stratum: 2,
                delay: 0x0400,
                dispersion: 0x0600,
                source: *b"GPS\0",
                origin: asked.transmit,
                transmit: ntp_time(s.bench.world.truth + model.wrong + off),
            }
        };
        match model.trick {
            Trick::Tag => back[0] ^= 1,
            Trick::Kiss => header.stratum = 0,
            Trick::Deny | Trick::Rate => (header.stratum, header.first) = (0, 0xe4),
            Trick::RateLater if turn > 0 => header.stratum = 0,
            _ => {}
        }
        match model.trick {
            Trick::Deny => header.source = if server % 2 == 0 { *b"DENY" } else { *b"RSTR" },
            Trick::Rate | Trick::RateLater if header.stratum == 0 => header.source = *b"RATE",
            _ => {}
        }
        let stray = model.trick == Trick::Stray;
        if stray || self.s.borrow_mut().rng.one_in(8) {
            // From somewhere else it is worth nothing, even with a good tag.
            let (from, port) = self.stranger(to, port);
            let day = 86_400 << 32;
            let transmit = header.transmit.wrapping_add(if stray { 0 } else { day });
            let other = Header { transmit, ..header };
            let other = ntp_answer(aead, &back, &other, &asked.unique);
            self.put(Some(server), Event::Datagram(flow, from, port, other));
            if stray {
                return;
            }
        }
        let answer = ntp_answer(aead, &back, &header, &asked.unique);
        let times = if model.trick == Trick::Repeats { 40 } else { 1 };
        for _ in 0..times {
            self.put_later(
                Some(server),
                Event::Datagram(flow, to, port, answer.clone()),
                model.slow[turn % 3],
            );
        }
    }

    /// Another address with the same port, or the same with another port.
    fn stranger(&mut self, to: Ipv6Addr, port: u16) -> (Ipv6Addr, u16) {
        if self.s.borrow_mut().rng.one_in(2) {
            (Ipv6Addr::from(u128::from(to) ^ 0x100), port)
        } else {
            (to, port ^ 1)
        }
    }

    /// What a name server says, or a stranger in its place.
    fn resolve(&mut self, question: &[u8], stranger: bool) -> Option<Vec<u8>> {
        let id = u16::from_be_bytes([question[0], question[1]]);
        let mut name = String::new();
        let mut at = 12;
        while question[at] != 0 {
            let end = at + 1 + usize::from(question[at]);
            name += std::str::from_utf8(&question[at + 1..end]).unwrap();
            name += ".";
            at = end;
        }
        let name = name.trim_end_matches('.');
        let time = name.strip_prefix("time.");
        let server = NAMES.iter().position(|n| *n == time.unwrap_or(name))?;
        let model = self.models[server];
        if stranger {
            return Some(dns_addresses(id, name, &[address(server, FALSE)]));
        }
        if model.stops == Stops::Name {
            return Some(dns_answer(id, 0x8183, name, &[]));
        }
        if time.is_some() {
            return Some(dns_addresses(id, name, &[address(server, 9)]));
        }
        if server % 2 == 1 {
            // By way of another name.
            let other = labels("other.test");
            let alias = dns_record(&[0xc0, 12], 5, &other);
            let own = dns_record(&other, 28, &address(server, 1).octets());
            return Some(dns_answer(id, 0x8180, name, &[own, alias]));
        }
        let first = if model.detour {
            nowhere(server)
        } else {
            address(server, 1)
        };
        Some(dns_addresses(id, name, &[first, address(server, 2)]))
    }

    /// A server takes a segment.
    fn serve(&mut self, flow: u64, data: &[u8]) {
        let now = self.count();
        let truth = self.s.borrow().bench.world.truth;
        let Some(conn) = self.conns.get_mut(&flow) else {
            return;
        };
        let model = self.models[conn.server];
        match model.stops {
            Stops::Tcp => return,
            Stops::Refuses => {
                let segment = aspis_nts::tcp::Segment::read(data).unwrap();
                let mut out = [0; 20];
                let reset = aspis_nts::tcp::Segment {
                    seq: 0,
                    ack: segment.seq.wrapping_add(1),
                    flags: 0x14,
                    window: 0,
                    mss: None,
                    data: &[],
                };
                reset.write(&mut out).unwrap();
                let server = Some(conn.server);
                self.put(server, Event::Segment(flow, out.to_vec()));
                return;
            }
            _ => {}
        }
        let new = conn.peer.receive(now, data);
        conn.came.extend(new);
        while let Some((kind, body)) = unframe(&mut conn.came) {
            if model.stops == Stops::Tls || conn.peer.closed() {
                continue;
            }
            match kind {
                HELLO => {
                    let theirs = conn.secret;
                    conn.secret ^= number(&body) as u64;
                    match model.trick {
                        Trick::Rubbish => conn.peer.write(&pattern(900, 0x90)),
                        Trick::Flood => conn.peer.write(&frame(DATA, &[1; 50_000])),
                        _ => {
                            let mut body = theirs.to_be_bytes().to_vec();
                            let month = 30 * i128::from(DAY);
                            for end in [-month, 2 * month] {
                                let end = (truth + model.around + end) / i128::from(S);
                                body.extend((end as i64).to_be_bytes());
                            }
                            body.push(u8::from(model.trick != Trick::Certificate));
                            conn.peer.write(&frame(CERTIFICATE, &body));
                        }
                    }
                }
                DATA => {
                    conn.asked.extend(body);
                    if conn.asked != ke::REQUEST || model.stops == Stops::Keys {
                        continue;
                    }
                    // Each is another one.
                    let secret = conn.secret.to_be_bytes();
                    let cookies: Vec<_> = (0..8)
                        .map(|n| [&secret[..], &[n], &[7; 91]].concat())
                        .collect();
                    let more = match (model.elsewhere, model.trick) {
                        (_, Trick::Nowhere) => {
                            let address = nowhere(conn.server).to_string();
                            vec![ke_record(record::SERVER, address.as_bytes())]
                        }
                        (_, Trick::Link) => vec![ke_record(record::SERVER, b"fe80::1")],
                        (1, _) => {
                            let name = format!("time.{}", NAMES[conn.server]);
                            vec![ke_record(record::SERVER, name.as_bytes())]
                        }
                        (2, _) => {
                            let address = address(conn.server, 8).to_string();
                            vec![
                                ke_record(record::SERVER, address.as_bytes()),
                                ke_record(record::PORT, &[0x10, 0]),
                            ]
                        }
                        _ => vec![],
                    };
                    let answer = match model.trick {
                        Trick::Cipher => ke_record(record::AEAD, &[0, 30]),
                        Trick::Error => ke_record(0x8002, &[0, 2]),
                        _ => ke_answer(model.aead, &cookies, &more),
                    };
                    conn.peer.write(&frame(DATA, &answer));
                    conn.peer.write(&frame(CLOSE, &[]));
                    conn.peer.close();
                }
                _ => {}
            }
        }
        self.speak(flow);
    }

    /// A server sends what its TCP has to send.
    fn speak(&mut self, flow: u64) {
        let now = self.count();
        let Some(conn) = self.conns.get_mut(&flow) else {
            return;
        };
        let server = conn.server;
        let mut all = Vec::new();
        while let Some(segment) = conn.peer.poll(now) {
            all.push(segment);
        }
        let due = conn.peer.due();
        if due != u64::MAX {
            self.way.push((due, Event::Tick(flow)));
        }
        for segment in all {
            self.put(Some(server), Event::Segment(flow, segment));
        }
    }

    /// Looks whose name is asked for, and that it isn't too early.
    fn begins(&mut self, question: &[u8]) {
        // The names have a label of one letter, or begin with `time`.
        if question[12] != 1 {
            return;
        }
        let server = usize::from(question[13] - b'a');
        // A name is asked for again until there is an address.
        let now = self.count();
        let late = self.last[server].is_none_or(|l| now >= l + FIRST_DELAY);
        if self.asking != Some(server) || self.connected || late {
            if let Some(last) = self.last[server] {
                assert!(now >= last + FIRST_DELAY, "server {server} again at once");
            }
            (self.asking, self.connected) = (Some(server), false);
            self.asked[server].push(now);
        }
        self.to(server);
    }
}

impl Outside for Net {
    type Tls = FakeTls;

    fn now(&mut self) -> u64 {
        let mut s = self.s.borrow_mut();
        let time = s.rng.below(3_000);
        s.bench.world.pass(time);
        s.now()
    }

    fn fresh(&mut self) -> bool {
        self.fresh += 1;
        !self.dry
    }

    fn random(&mut self, out: &mut [u8]) {
        assert!(self.fresh > 0, "no round has begun");
        let mut s = self.s.borrow_mut();
        out.iter_mut().for_each(|b| *b = s.rng.next() as u8);
    }

    fn changes(&mut self) -> u64 {
        self.changes
    }

    fn addressed(&mut self) -> bool {
        self.addressed
    }

    fn name_server(&self, n: usize) -> Option<Ipv6Addr> {
        RESOLVERS.get(n).copied().filter(|_| n < self.resolvers)
    }

    fn open_datagrams(&mut self) -> Result<(), NoWay> {
        self.flows += 1;
        self.datagrams = self.addressed.then_some(self.flows);
        self.in_datagrams.clear();
        self.datagrams.map(|_| ()).ok_or(NoWay)
    }

    fn send_datagram(&mut self, to: Ipv6Addr, port: u16, data: &[u8]) -> Result<(), NoWay> {
        let flow = self.datagrams.filter(|_| self.addressed).ok_or(NoWay)?;
        let server = if RESOLVERS.contains(&to) {
            self.begins(data);
            None
        } else {
            let server = usize::from(to.segments()[2]);
            assert!(data.len() <= ntp::MAX_QUESTION);
            assert_ne!(to.segments()[7], FALSE, "a stranger's answer");
            self.to(server);
            if to == nowhere(server) {
                return Err(NoWay);
            }
            Some(server)
        };
        self.put(server, Event::DatagramOut(flow, to, port, data.to_vec()));
        Ok(())
    }

    fn receive_datagram(&mut self, into: &mut [u8]) -> Option<(Ipv6Addr, u16, usize)> {
        let (from, port, data) = self.in_datagrams.pop_front()?;
        into.iter_mut().zip(&data).for_each(|(to, b)| *to = *b);
        Some((from, port, data.len()))
    }

    fn open_segments(&mut self, to: Ipv6Addr) -> Result<(), NoWay> {
        assert_ne!(to.segments()[7], FALSE, "a stranger's answer");
        if to == nowhere(usize::from(to.segments()[2])) {
            return Err(NoWay);
        }
        self.flows += 1;
        self.segments = self.addressed.then_some(self.flows);
        self.connected = true;
        self.in_segments.clear();
        self.segments.ok_or(NoWay)?;
        let mut s = self.s.borrow_mut();
        let conn = Conn {
            server: usize::from(to.segments()[2]),
            peer: Peer::new(s.rng.next() as u32),
            came: Vec::new(),
            secret: s.rng.next(),
            asked: Vec::new(),
        };
        // The servers forget old ones.
        self.conns.retain(|flow, _| *flow + 4 > self.flows);
        self.conns.insert(self.flows, conn);
        Ok(())
    }

    fn send_segment(&mut self, segment: &[u8]) -> Result<(), NoWay> {
        let flow = self.segments.filter(|_| self.addressed).ok_or(NoWay)?;
        let server = self.conns[&flow].server;
        self.to(server);
        self.put(Some(server), Event::SegmentOut(flow, segment.to_vec()));
        Ok(())
    }

    fn receive_segment(&mut self, into: &mut [u8]) -> Option<usize> {
        let data = self.in_segments.pop_front()?;
        into.iter_mut().zip(&data).for_each(|(to, b)| *to = *b);
        Some(data.len())
    }

    fn tls(&mut self, server: &Server<'_>) -> Option<FakeTls> {
        assert_eq!(NAMES.iter().position(|n| *n == server.name), self.asking);
        Some(FakeTls::new(self.s.borrow_mut().rng.next()))
    }

    fn note(&mut self, note: Note) {
        let mut s = self.s.borrow_mut();
        if matches!(note, Note::NoAnswer | Note::Disagree | Note::OneRoot) {
            s.round_ends();
            self.asking = None;
        }
        s.notes.push(note);
    }
}

/// The time service, in front of the bench of its own tests.
pub struct Service {
    pub s: Share,
    changes: u64,
    last: Option<State>,
}

impl Service {
    pub fn new(s: &Share) -> Service {
        Service {
            s: Rc::clone(s),
            changes: 0,
            last: None,
        }
    }
}

impl TimeService for Service {
    fn changes(&mut self) -> u64 {
        let state = self.state();
        if self.last != Some(state) {
            self.last = Some(state);
            self.changes += 1;
        }
        self.changes
    }

    fn state(&mut self) -> State {
        let s = self.s.borrow();
        s.bench.clock.state(s.now())
    }

    fn trying(&mut self, what: NetworkState) {
        let mut s = self.s.borrow_mut();
        if what == NetworkState::TRYING {
            assert_eq!(s.round, None, "two rounds at once");
            s.round = Some(s.now());
            s.disturbed = false;
        } else {
            s.round_ends();
        }
        s.states.push(what);
        s.bench.clock.trying(what).unwrap();
    }

    fn agreed(&mut self, time: Date, uncertainty: u64, at: u64) -> Result<u64, NotTaken> {
        let mut s = self.s.borrow_mut();
        s.round_ends();
        let wrong = time.as_nanos() - s.truth(at);
        let got = s.bench.agreed(time, uncertainty, at);
        let got = got.map(|a| a.number).map_err(NotTaken::Refused);
        assert_ne!(got, Err(NotTaken::Refused(NotAgreed::TooWide)));
        assert_ne!(got, Err(NotTaken::Refused(NotAgreed::BadMoment)));
        if got.is_ok() {
            s.bench.vouched = wrong;
        }
        s.waits = got == Err(NotTaken::Refused(NotAgreed::Loading));
        s.handed.push((wrong, got));
        got
    }
}
