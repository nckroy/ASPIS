// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! All that a boot test's guest finds behind its router: a name server and
//! the five time servers of [`crate::list`]. It takes whole IPv6 packets and
//! gives them, and has no socket and no clock: whoever has it passes it the
//! moment, in nanoseconds since it began.
//!
//! **The guest is hostile to it only by mistake,** so what no guest should
//! send is an error, or a panic of [`TimeServer`], and the run fails.

use std::net::Ipv6Addr;

use aspis_nts::dns;

use crate::issue::Dates;
use crate::list::SERVERS;
use crate::names;
use crate::places::{PACKET_MAX, RESOLVER, SCENE, address};
use crate::server::{Plan, Stops, TimeServer, Trick};

const SECOND: u64 = 1_000_000_000;
const DAY: i64 = 86_400;

const IPV6: usize = 40;
const TCP: u8 = 6;
const UDP: u8 = 17;

/// What becomes of the servers, in the order in which the guest asks for
/// their names. It draws that order, so no scene can name a server. A new scene
/// ([`SCENE`]) begins with honest servers and a new order. It is for the time
/// between two rounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scene {
    /// The first lies by an hour, inside its certificate's dates. The second
    /// is silent. The others are right, and say it slowly, in small pieces.
    First,
    /// One lies by an hour and one is right. The third answers too late, the
    /// fourth has another's name in its certificate, and the fifth's comes
    /// from another root.
    Refused,
    /// All answer in time, and no three agree: two are right, two are an hour
    /// ahead, and one is an hour behind.
    Disagree,
    /// All are right and quick.
    Honest,
}

/// How far the liar is ahead, in seconds.
pub const LIE: i64 = 3_600;
/// How late an answer comes that is late. The node takes it for a second.
const LATE: u64 = 1_500_000_000;

impl Scene {
    pub fn named(name: &str) -> Option<Scene> {
        match name {
            "first" => Some(Scene::First),
            "refused" => Some(Scene::Refused),
            "disagree" => Some(Scene::Disagree),
            "honest" => Some(Scene::Honest),
            _ => None,
        }
    }

    /// Makes the server that is asked for in the place `place` what it is
    /// here, and says what that is. `late` is how late its time comes.
    fn fate(self, place: usize, plan: &mut Plan, late: &mut u64) -> &'static str {
        let lie = i128::from(LIE) * i128::from(SECOND);
        match (self, place) {
            (Scene::First | Scene::Refused, 0) | (Scene::Disagree, 2 | 3) => {
                plan.wrong = lie;
                "lies by an hour"
            }
            (Scene::Disagree, 4) => {
                plan.wrong = -lie;
                "is an hour behind"
            }
            (Scene::Refused, 2) => {
                *late = LATE;
                "is late"
            }
            (Scene::Refused, 3) => {
                plan.trick = Trick::Name;
                "has another's certificate"
            }
            (Scene::Refused, 4) => {
                plan.trick = Trick::Root;
                "is under another root"
            }
            (Scene::Refused | Scene::Disagree | Scene::Honest, _) => "is right",
            (Scene::First, 1) => {
                plan.stops = Stops::Dead;
                "is silent"
            }
            (Scene::First, _) => {
                (plan.piece, plan.pause) = (200, SECOND / 20);
                "is right and slow"
            }
        }
    }
}

pub struct Outside {
    scene: Scene,
    /// The true time when it began, in seconds since 1970.
    truth: i64,
    servers: Vec<TimeServer>,
    /// The servers in the order in which their names were asked for.
    order: Vec<usize>,
    /// How late each server's time comes, in nanoseconds.
    late: Vec<u64>,
    /// Packets for the guest, and when each goes.
    out: Vec<(u64, Vec<u8>)>,
    /// Lines for the log.
    pub lines: Vec<String>,
}

impl Outside {
    /// Begins at `truth`. Every certificate is valid from a day before it to 90
    /// days after it.
    pub fn new(scene: Scene, truth: i64) -> Outside {
        let dates: Dates = (truth - DAY, truth + 90 * DAY);
        let plan = |(n, s): (u16, &aspis_public_cert::servers::Server<'static>)| {
            Plan::honest(s.name, s.root.name(), address(n))
        };
        let servers = (0..).zip(&SERVERS).map(plan);
        Outside {
            scene,
            truth,
            servers: servers.map(|p| TimeServer::new(p, dates)).collect(),
            order: Vec::new(),
            late: vec![0; SERVERS.len()],
            out: Vec::new(),
            lines: Vec::new(),
        }
    }

    /// The true time, in seconds since 1970.
    pub fn truth(&self, now: u64) -> i64 {
        self.truth + (now / SECOND) as i64
    }

    /// Whether a server gave a time yet.
    pub fn told(&self) -> bool {
        self.servers.iter().any(|s| s.did.questions > 0)
    }

    /// Begins another scene.
    fn plays(&mut self, name: &[u8]) -> Result<(), String> {
        let name = String::from_utf8_lossy(name);
        self.scene = Scene::named(&name).ok_or(format!("there is no scene {name}"))?;
        for s in &mut self.servers {
            s.plan = Plan::honest(s.plan.name, s.plan.root, s.plan.address);
        }
        self.late.fill(0);
        self.order.clear();
        self.lines.push(format!("the scene {name} begins"));
        Ok(())
    }

    /// A packet of the guest's comes, from its IPv6 header on, or a scene's
    /// name after [`SCENE`].
    pub fn comes(&mut self, packet: &[u8], now: u64) -> Result<(), String> {
        if let Some((&SCENE, name)) = packet.split_first() {
            return self.plays(name);
        }
        if packet.len() < IPV6 || packet.len() > PACKET_MAX || packet[0] >> 4 != 6 {
            return Err(format!("{} octets that are no packet", packet.len()));
        }
        let ip = |at: usize| {
            let octets: [u8; 16] = packet[at..at + 16].try_into().expect("16 octets");
            Ipv6Addr::from(octets)
        };
        let (from, to, upper) = (ip(8), ip(24), &packet[IPV6..]);
        match packet[6] {
            TCP => match self.servers.iter_mut().find(|s| s.is_at(to)) {
                Some(server) => server.segment(packet),
                None => return Err(format!("a segment to {to}")),
            },
            UDP if upper.len() >= 8 => {
                let port = |at: usize| u16::from_be_bytes([upper[at], upper[at + 1]]);
                let ends = ((from, port(0)), (to, port(2)));
                self.question(ends, &upper[8..], now)?;
            }
            next => return Err(format!("a packet with the next header {next}")),
        }
        Ok(())
    }

    fn question(
        &mut self,
        (from, to): ((Ipv6Addr, u16), (Ipv6Addr, u16)),
        data: &[u8],
        now: u64,
    ) -> Result<(), String> {
        let (answer, late) = if to == (RESOLVER, dns::PORT) {
            let (_, name) = names::asked(data);
            let of = |s: &TimeServer| s.plan.name == name;
            let server = self.servers.iter().position(of);
            let server = server.ok_or(format!("it asks for the name {name}"))?;
            self.is_asked(server);
            let at = address(server as u16);
            (Some(names::answer(data, &[at])), 0)
        } else {
            let truth = i128::from(self.truth) * i128::from(SECOND) + i128::from(now);
            let mut servers = self.servers.iter_mut().zip(&self.late);
            let server = servers.find(|(s, _)| s.is_at(to.0));
            let (server, late) = server.ok_or(format!("a datagram to {} port {}", to.0, to.1))?;
            (server.datagram(to, data, truth), *late)
        };
        if let Some(answer) = answer {
            self.out.push((now + late, datagram(to, from, &answer)));
        }
        Ok(())
    }

    /// A server's name was asked for, and the first time says what it is.
    fn is_asked(&mut self, server: usize) {
        if self.order.contains(&server) {
            return;
        }
        let plan = &mut self.servers[server].plan;
        let late = &mut self.late[server];
        let is = self.scene.fate(self.order.len(), plan, late);
        self.lines.push(format!("{} {is}", plan.name));
        self.order.push(server);
    }

    /// Everybody does what there is to do. The packets for the guest.
    pub fn poll(&mut self, now: u64) -> Vec<Vec<u8>> {
        let due = self.out.extract_if(.., |(at, _)| *at <= now);
        let mut out: Vec<_> = due.map(|(_, packet)| packet).collect();
        for s in &mut self.servers {
            out.extend(s.poll(now));
        }
        out
    }

    /// When there is something to do next, if ever.
    pub fn due(&mut self, now: u64) -> Option<u64> {
        let servers = self.servers.iter_mut().filter_map(|s| s.due(now));
        let late = self.out.iter().map(|(at, _)| *at);
        servers.chain(late).min()
    }

    /// What each server did.
    pub fn did(&self) -> String {
        let one = |s: &TimeServer| {
            let d = s.did;
            format!(
                "{} had {} connections, {} handshakes and {} questions",
                s.plan.name, d.connections, d.handshakes, d.questions
            )
        };
        let all: Vec<String> = self.servers.iter().map(one).collect();
        all.join("; ")
    }
}

/// A packet with a datagram.
fn datagram(from: (Ipv6Addr, u16), to: (Ipv6Addr, u16), data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(8 + data.len()).expect("a small answer");
    let mut upper = [from.1, to.1, length, 0].map(u16::to_be_bytes).concat();
    upper.extend(data);
    let sum = checksum(from.0, to.0, &upper);
    upper[6..8].copy_from_slice(&sum.to_be_bytes());
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend(length.to_be_bytes());
    packet.extend([UDP, 64]);
    packet.extend(from.0.octets());
    packet.extend(to.0.octets());
    packet.extend(upper);
    packet
}

/// A datagram's checksum, in which zero has another form (RFC 8200, section
/// 8.1).
fn checksum(from: Ipv6Addr, to: Ipv6Addr, upper: &[u8]) -> u16 {
    let length = (upper.len() as u32).to_be_bytes();
    let (from, to) = (from.octets(), to.octets());
    let parts: [&[u8]; 5] = [&from, &to, &length, &[0, 0, 0, UDP], upper];
    let pairs = parts.iter().flat_map(|p| p.chunks(2));
    let words = pairs.map(|p| u32::from(p[0]) << 8 | u32::from(*p.get(1).unwrap_or(&0)));
    let mut sum: u32 = words.sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    match !(sum as u16) {
        0 => 0xffff,
        sum => sum,
    }
}
