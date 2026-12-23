// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A [`Stack`](crate::Stack) that is driven by octets, for the fuzz target
//! `net-stack`.
//!
//! The input is a [`Config`], a seed for randomness, and then up to
//! [`STEPS`] steps: frames, sends, jumps of the clock, and changes of the
//! link and of the client. The oracle is [`Watched`], which the seeded link
//! model uses too. At the end, when nothing more arrives, every datagram
//! that still waits must be sent or given up.
//!
//! The stack draws its addresses, so an input can't name them. In a frame,
//! [`OURS`], [`GLOBAL`] and [`TENTATIVE`] stand for the stack's first three
//! addresses, with their groups. Nor can it name the number that a DHCPv6
//! server must repeat, so the step for a server's message fills that in.
//!
//! With the feature `time-flows`, a bit of the first octet opens the two
//! flows for the time's servers (C34c), and spare changes use them.

extern crate alloc;

use alloc::{collections::BTreeSet, format, string::String, vec, vec::Vec};
use core::net::Ipv6Addr;

use super::{
    FAR, Frame, GLOBAL, NODES, OUR_MAC, OURS, PEER, PEER_MAC, TENTATIVE, announcement, bad_frames,
    claim_frame,
    dhcp::{
        self, SERVER, SERVER_2, Sent as Question, address, answers, group, message, name_servers,
        number, option, status,
    },
    good_frames, group_mac, group_of, link_option, neighbor, prefix_option, query, query_frame,
    repair, udp,
    watch::{Did, Seen, Watched, to},
};
#[cfg(feature = "time-flows")]
use super::{tcp, watch::TIME};
use crate::{
    Mac, Prefix,
    dhcp::{Ignored, SERVERS},
    stack::{Config, Line, Outbound, Refused, Sent},
};

/// Most steps that are taken from an input.
pub const STEPS: usize = 200;
/// The longest input: that is about 40 of the longest frames, or 200 of
/// ordinary ones.
pub const INPUT_MAX: usize = 64 << 10;

/// The fixed address that an input can ask for.
const FIXED: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xf, 0, 0, 0, 0, 7);
/// A neighbor there.
const NEAR: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xf, 0, 0, 0, 0, 8);

/// Everything that an input can bring about.
pub const KINDS: &[&str] = &[
    "sent",
    "parked",
    "not-open",
    "not-allowed",
    "too-long",
    "no-route",
    "no-address",
    "unreachable",
    "given-up",
    "delivered",
    "keep",
    "router-solicitation",
    "probe",
    "solicitation",
    "advertisement",
    "echo-reply",
    "report",
    "link-up",
    "link-down",
    "link-unfit",
    "gateway-elsewhere",
    "assigned",
    "collision",
    "defended",
    "failed",
    "router",
    "router-gone",
    "router-refused",
    "managed",
    "leased",
    "lease-over",
    "solicit",
    "request",
    "renew",
    "rebind",
    "decline",
    "information",
    "named",
    "refused",
    "not-usable",
    "ignored",
    // A lease that was a peer's address went when that peer was called.
    "unhidden",
    // It found itself in another network, and took another name there.
    "renamed",
    // The time's flows: what went, what was refused as a neighbor's, and
    // what came.
    #[cfg(feature = "time-flows")]
    "time-sent",
    #[cfg(feature = "time-flows")]
    "time-refused",
    #[cfg(feature = "time-flows")]
    "time-datagram",
    #[cfg(feature = "time-flows")]
    "time-segment",
];

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn octet(&mut self) -> u8 {
        self.take(1).first().copied().unwrap_or(0)
    }

    fn number(&mut self) -> u16 {
        u16::from(self.octet()) << 8 | u16::from(self.octet())
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let (taken, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        taken
    }
}

/// The nth of a list, from the start again after its end.
fn nth<T: Copy>(of: &[T], n: u8) -> T {
    of[usize::from(n) % of.len()]
}

/// A router that may or may not exist.
fn router(n: u8) -> Ipv6Addr {
    match n {
        0 => PEER,
        n => Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xa, n.into()),
    }
}

fn prefix(n: u8) -> Ipv6Addr {
    match n {
        0 => Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        n => Ipv6Addr::new(0x2001, 0xdb8, 0xa, n.into(), 0, 0, 0, 0),
    }
}

fn card(n: u8) -> Mac {
    match n {
        0 => PEER_MAC,
        1 => OUR_MAC,
        n => Mac([2, 0, 0, 0, 1, n]),
    }
}

/// Puts the stack's addresses in the places of the seeds'.
fn name(frame: &mut [u8], own: &[Ipv6Addr]) {
    for (ip, seeds) in own.iter().zip([OURS, GLOBAL, TENTATIVE]) {
        let swap = |frame: &mut [u8], from: &[u8], to: &[u8]| {
            let mut at = 0;
            while let Some(place) = frame.get_mut(at..at + from.len()) {
                if place == from {
                    place.copy_from_slice(to);
                    at += from.len();
                } else {
                    at += 1;
                }
            }
        };
        swap(frame, &seeds.octets(), &ip.octets());
        let (from, to) = (group_of(seeds), group_of(*ip));
        swap(frame, &from.octets(), &to.octets());
        if frame.get(..6) == Some(&group_mac(from).0[..]) {
            frame[..6].copy_from_slice(&group_mac(to).0);
        }
    }
}

/// What a run has seen.
struct Run {
    w: Watched,
    met: BTreeSet<&'static str>,
    /// The last frames that the stack sent.
    sent: Vec<Vec<u8>>,
    /// The last neighbors that it asked for.
    asked: Vec<Ipv6Addr>,
    /// The time's flows are open.
    #[cfg(feature = "time-flows")]
    has_time: bool,
}

impl Run {
    /// Notes what the last call did. The timers' calls keep only the last
    /// one's list, so frames and lines are taken from where they gather.
    fn note(&mut self) {
        for did in &self.w.did {
            match did {
                Did::Keep(_) => self.met.insert("keep"),
                Did::Deliver(..) => self.met.insert("delivered"),
                _ => false,
            };
        }
        if self.w.given_up > 0 {
            self.met.insert("given-up");
        }
        for (why, n) in self.w.stack.counts().dhcp.iter() {
            if n > 0 {
                self.met.insert(match why {
                    Ignored::Refused => "refused",
                    Ignored::NothingUsable => "not-usable",
                    _ => "ignored",
                });
            }
        }
        let names = self.w.questions.iter().rev();
        let mut names = names.filter_map(|(_, q)| q.client.as_ref());
        if let (Some(last), Some(before)) = (names.next(), names.next())
            && last != before
        {
            self.met.insert("renamed");
        }
        if self.w.stack.dns_servers().next().is_some() {
            self.met.insert("named");
        }
        self.w.got.clear();
        #[cfg(feature = "time-flows")]
        self.w.got_time.clear();
        for line in self.w.lines.drain(..) {
            self.met.insert(match line {
                Line::LinkUp(_) => "link-up",
                Line::LinkDown => "link-down",
                Line::LinkUnfit(_) => "link-unfit",
                Line::GatewayElsewhere(_) => "gateway-elsewhere",
                Line::Assigned(_) => "assigned",
                Line::Collision(..) => "collision",
                Line::Defended(..) => "defended",
                Line::Failed(_) => "failed",
                Line::Router(_) => "router",
                Line::RouterGone(_) => "router-gone",
                Line::RouterRefused(_) => "router-refused",
                Line::Managed(..) => "managed",
                Line::Leased(..) => "leased",
                Line::LeaseOver(_) => "lease-over",
            });
        }
        for frame in self.w.frames.drain(..) {
            let seen = Seen::new(&frame);
            let kind = match seen.kind {
                Some(133) => "router-solicitation",
                Some(135) if seen.is_probe() => "probe",
                Some(135) => {
                    self.asked.push(seen.target());
                    "solicitation"
                }
                Some(136) => "advertisement",
                Some(129) => "echo-reply",
                Some(143) => "report",
                None if seen.destination == SERVERS => match frame[62] {
                    1 => "solicit",
                    3 => "request",
                    5 => "renew",
                    6 => "rebind",
                    9 => "decline",
                    _ => "information",
                },
                _ => "sent",
            };
            self.met.insert(kind);
            self.sent.push(frame);
        }
        let old = self.sent.len().saturating_sub(16);
        self.sent.drain(..old);
        let old = self.asked.len().saturating_sub(16);
        self.asked.drain(..old);
    }

    fn own(&self, n: u8) -> Ipv6Addr {
        let own: Vec<_> = self.w.stack.addresses().map(|(ip, _)| ip).collect();
        match own.is_empty() {
            true => OURS,
            false => nth(&own, n),
        }
    }

    fn frame(&mut self, frame: &[u8]) {
        let now = self.w.now;
        self.w.frame(frame, now);
    }

    fn send(&mut self, d: &Outbound, length: usize) {
        let now = self.w.now;
        let leased = |w: &Watched| w.stack.leased().is_some_and(|(ip, _)| ip == d.remote);
        let hidden = leased(&self.w);
        let (_, sent) = self.w.send(d, &[0x5a; 1500][..length], now);
        if hidden && !leased(&self.w) {
            self.met.insert("unhidden");
        }
        self.met.insert(match sent {
            Sent::Out => "sent",
            Sent::Parked => "parked",
            Sent::Refused(why) => match why {
                Refused::NotOpen => "not-open",
                Refused::NotAllowed => "not-allowed",
                Refused::TooLong => "too-long",
                Refused::NoRoute => "no-route",
                Refused::NoAddress => "no-address",
                Refused::Unreachable => "unreachable",
            },
        });
    }

    /// A DHCPv6 server answers the last question, whatever that was. The
    /// number is the question's, which an input can't know.
    fn server_says(&mut self, how: u8, [what, times, more]: [u8; 3]) {
        let none = || Question {
            kind: 11,
            transaction: [1, 2, 3],
            client: None,
            server: None,
            address: None,
            elapsed: 0,
        };
        let q = self.w.asked().cloned().unwrap_or_else(none);
        let lease = |n: u8| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0x1ea5, 0, 0, n.into());
        let ip = match what % 8 {
            n @ 0..5 => lease(n),
            5 => self.own(what / 8),
            // A peer elsewhere, which nobody here would defend.
            6 if what / 8 == 31 => FAR,
            6 => NODES,
            _ => q.address.unwrap_or(lease(0)),
        };
        let (t1, t2) = nth(
            &[
                (0, 0),
                (30, 60),
                (u32::MAX, u32::MAX),
                (0, 40),
                (60, 30),
                (1, 1),
            ],
            times,
        );
        let (preferred, valid) = nth(
            &[
                (90, 120),
                (60, 60),
                (0, 0),
                (u32::MAX, u32::MAX),
                (0, 90),
                (9, 8),
                (1, 59),
            ],
            times / 6,
        );
        let mut inside = Vec::new();
        if more & 0x80 != 0 {
            inside.push(address(q.address.unwrap_or(lease(1)), 0, 0, &[]));
        }
        inside.push(address(ip, preferred, valid, &[]));
        if more & 12 != 0 {
            inside.push(status(u16::from(more >> 2 & 3), ""));
        }
        let id = match (how & 1, &q.server) {
            (0, Some(asked)) => asked.clone(),
            (0, None) => SERVER.to_vec(),
            _ => SERVER_2.to_vec(),
        };
        let mut options = vec![option(2, &id), group(0, t1, t2, &inside)];
        options.extend(q.client.as_ref().map(|c| option(1, c)));
        if more & 3 != 0 {
            options.push(status(u16::from(more & 3), "no"));
        }
        if more & 0x10 != 0 {
            options.push(name_servers(&[lease(0x53), ip, lease(what)]));
        }
        if more & 0x20 != 0 {
            options.push(option(7, &[255]));
        }
        if more & 0x40 != 0 {
            let n = nth(&[60, 0, 600, u32::MAX, 86_400], what);
            options.extend([32, 82, 83].map(|code| number(code, n)));
        }
        // A question of settings has no group in its answer.
        if q.client.is_none() && how & 4 == 0 {
            options.remove(1);
        }
        let answers = answers(&q.exchange().question);
        let kind = if how & 2 != 0 { 9 - answers } else { answers };
        let node = (self.w.link_local().unwrap_or(OURS), OUR_MAC);
        let octets = message(kind, q.transaction, &options);
        self.frame(&dhcp::frame(PEER, PEER_MAC, node, &octets));
    }

    /// The time's flows. The lowest bit of `how` picks the one of datagrams
    /// or the one of segments, and the rest what happens.
    #[cfg(feature = "time-flows")]
    fn time(&mut self, how: u8, [what, whom]: [u8; 2]) {
        let flow = TIME[usize::from(how % 2)];
        let session = flow.1;
        let Some(port) = self.w.stack.flow_port(session) else {
            // The input didn't ask for these flows.
            return;
        };
        let tcps = session == TIME[1].1;
        let theirs = if tcps { 4460 } else { 123 };
        let now = self.w.now;
        match how / 2 {
            // It sends to a server, or to somebody on the link.
            n @ 0..3 => {
                let remote = match (n, whom) {
                    (0, _) => FAR,
                    (_, 0) => self.own(what),
                    (_, n) => Ipv6Addr::from_bits(prefix(0).to_bits() | u128::from(n)),
                };
                let mut d = to(remote);
                (d.unproved, d.remote_port) = (true, theirs);
                if n == 2 {
                    d.remote_port = what.into();
                }
                // A header that lies.
                let length = nth(&[20, 21, 100, 1232, 1452, 1453], what);
                let (_, sent) = self.w.send_time(session, &d, &[0x5a; 1500][..length], now);
                let own = remote == self.own(what);
                let named = self.w.stack.dns_servers().any(|ip| ip == remote);
                match sent {
                    Sent::Out | Sent::Parked => {
                        // To a neighbor nothing goes at all, as `Watched` sees.
                        assert!(!own || named, "the node calls itself");
                        self.met.insert("time-sent");
                    }
                    Sent::Refused(Refused::NotAllowed) => {
                        self.met.insert("time-refused");
                    }
                    Sent::Refused(_) => {}
                }
            }
            // A packet comes, whose ports may be a little off.
            3 | 4 => {
                let own = self.own(whom);
                let off = |bit: u8| u16::from(what & bit != 0);
                let (from, to) = (theirs ^ off(1), port ^ off(2));
                let other = what & 4 != 0;
                let data = &[0x33; 40][..usize::from(what >> 3)];
                let segment = tcps != other;
                let packet = match segment {
                    true => tcp(from, to, data),
                    false => udp(from, to, data),
                };
                let upper = if segment { 6 } else { 17 };
                let frame = Frame::new(own, 60, upper, packet).from(FAR);
                // `repair` knows where TCP has its checksum.
                let mut frame = frame.with(|f| f.sum = false).octets();
                repair(&mut frame);
                self.w.got_time.clear();
                self.frame(&frame);
                // Datagrams come from any port, and segments from one.
                let right = !other && to == port && (from == theirs || !tcps);
                let got = core::mem::take(&mut self.w.got_time);
                assert!(right || got.is_empty(), "{got:?} isn't for it");
                if let [(of, got)] = &got[..] {
                    assert_eq!((*of, got.remote, got.remote_port), (session, FAR, from));
                    let name = if segment {
                        "time-segment"
                    } else {
                        "time-datagram"
                    };
                    self.met.insert(name);
                }
            }
            _ => self.w.open_time(flow),
        }
    }

    fn step(&mut self, input: &mut Reader<'_>) {
        let tag = input.octet();
        let (step, how) = (tag % 8, tag / 8);
        match step {
            RAW => {
                let length = input.number().into();
                let mut frame = input.take(length).to_vec();
                if how & 2 == 0 {
                    let own: Vec<_> = self.w.stack.addresses().map(|(ip, _)| ip).collect();
                    name(&mut frame, &own);
                }
                if how & 1 == 0 {
                    repair(&mut frame);
                }
                self.frame(&frame);
            }
            AGAIN => {
                let Some(mut frame) = self.sent.iter().rev().nth(usize::from(how % 16)).cloned()
                else {
                    return;
                };
                if how & 16 != 0 {
                    let at = usize::from(input.number()) % frame.len();
                    frame[at] = input.octet();
                    repair(&mut frame);
                }
                self.frame(&frame);
            }
            SEND => {
                let whom = input.octet();
                let near = |n: u8| Ipv6Addr::from_bits(prefix(0).to_bits() | u128::from(n));
                let remote = match whom {
                    0 => FAR,
                    1 => NEAR,
                    2 => NODES,
                    3 => self.own(0),
                    4 => GLOBAL,
                    5..128 => router(whom - 5),
                    _ => near(whom),
                };
                let mut d = to(remote);
                d.unproved = how & 1 != 0;
                if how & 2 != 0 {
                    d.local = self.own(input.octet());
                }
                let length = nth(&[1, 100, 1232, 1452, 1453, 1500], how / 4);
                self.send(&d, length);
            }
            CLOCK => {
                let ms = self.w.second / 1000;
                let by = match how % 4 {
                    // Exactly to the next timer.
                    0 => 0,
                    1 => u64::from(input.number()) * ms,
                    2 => u64::from(input.octet()) * self.w.second,
                    // This is a server that slept.
                    _ => u64::from(input.number()) * self.w.second,
                };
                let next = self.w.stack.next().filter(|_| by == 0);
                self.w.tick(next.unwrap_or(self.w.now + by).max(self.w.now));
            }
            ANSWER => {
                let Some(target) = self.asked.iter().rev().nth(usize::from(how % 8)).copied()
                else {
                    return;
                };
                let mac = card(input.octet());
                let flags = nth(&[0x60, 0xe0, 0x40, 0x20], how / 8);
                let packet = neighbor(136, flags, target, &link_option(2, mac));
                let frame = Frame::new(self.own(0), 255, 58, packet).from(target);
                self.frame(&frame.with(|f| f.from = mac).octets());
            }
            ANNOUNCE => {
                let (r, p, times) = (input.octet(), input.octet(), input.octet());
                let mac = card(r.wrapping_add(2));
                let valid = nth(&[86_400, 0, 1, 600, 7200, u32::MAX], times);
                let preferred = nth(&[valid, 0, 60], times / 6);
                // M and O, and a prefix that is on the link and not for
                // addresses of our own making.
                let bit = |bit, flag| if how & bit != 0 { flag } else { 0 };
                let of = 0xc0 & !bit(16, 0x40);
                let option = [
                    link_option(1, mac),
                    prefix_option(prefix(p), 64, of, valid, preferred),
                ];
                let mut packet = announcement(bit(4, 0x80) | bit(8, 0x40), &option.concat());
                let lifetime: u16 = nth(&[1800, 0, 5, u16::MAX], how);
                packet[6..8].copy_from_slice(&lifetime.to_be_bytes());
                let frame = Frame::new(NODES, 255, 58, packet).from(router(r));
                self.frame(&frame.with(|f| f.from = mac).octets());
            }
            #[cfg(feature = "time-flows")]
            CHANGE if self.has_time && (TIME_DOES..SERVER_SAYS).contains(&how) => {
                let rest = [input.octet(), input.octet()];
                self.time(how - TIME_DOES, rest);
            }
            CHANGE if how >= SERVER_SAYS => {
                let rest = [input.octet(), input.octet(), input.octet()];
                self.server_says(how - SERVER_SAYS, rest);
            }
            CHANGE => {
                let now = self.w.now;
                match how % 6 {
                    0 => self.w.link(true, 1514, now),
                    1 => self.w.link(false, 1514, now),
                    2 => self.w.link(true, 1293, now),
                    3 => self.w.link(true, 9014, now),
                    4 => self.w.close(true),
                    _ => self.w.close(false),
                }
            }
            // A stranger calls, and the client answers.
            _ => {
                let own = self.own(how);
                let stranger = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 1, input.number());
                let from = if own.is_unicast_link_local() {
                    Ipv6Addr::from_bits(stranger.to_bits() & 0xffff_ffff | 0xfe80 << 112)
                } else {
                    stranger
                };
                let frame = Frame::new(own, 64, 17, udp(4000, 51515, b"hello")).from(from);
                self.frame(&frame.octets());
                if !self.w.got.is_empty() {
                    self.met.insert("delivered");
                    let mut d = to(from);
                    d.unproved = true;
                    d.local = own;
                    self.send(&d, 5);
                }
            }
        }
    }
}

// The steps, in the low 3 bits of the first octet. The rest says how.
const RAW: u8 = 0;
const AGAIN: u8 = 1;
const SEND: u8 = 2;
const CLOCK: u8 = 3;
const ANSWER: u8 = 4;
const ANNOUNCE: u8 = 5;
const CHANGE: u8 = 6;
const STRANGER: u8 = 7;
/// From here on, [`CHANGE`]'s `how` is a message of a DHCPv6 server.
const SERVER_SAYS: u8 = 24;
/// From here on it is something with the time's flows, if they are open.
#[cfg(feature = "time-flows")]
const TIME_DOES: u8 = 12;
/// The bit of the first octet that opens them. Without it an input means what
/// it meant before there were such flows.
#[cfg(feature = "time-flows")]
const HAS_TIME: u8 = 32;

/// Runs an input, and says what it brought about. It panics when something
/// is wrong.
pub fn run(input: &[u8]) -> Vec<&'static str> {
    let mut input = Reader(input);
    let how = input.octet();
    let config = Config {
        counts: nth(&[1000, 62_500_000, 999_983, 1_000_000_000], how & 3),
        address: (how & 4 != 0).then(|| (FIXED, Prefix::slash_64(&FIXED))),
        gateway: nth(&[None, Some(PEER), Some(NEAR), Some(FAR)], how >> 3 & 3),
    };
    let seed = input.octet().into();
    let mut run = Run {
        w: Watched::new(config, None, OUR_MAC, seed),
        met: BTreeSet::new(),
        sent: Vec::new(),
        asked: Vec::new(),
        #[cfg(feature = "time-flows")]
        has_time: how & HAS_TIME != 0,
    };
    #[cfg(feature = "time-flows")]
    if run.has_time {
        TIME.into_iter().for_each(|flow| run.w.open_time(flow));
    }
    run.w.up(0);
    run.note();
    for _ in 0..STEPS {
        if input.0.is_empty() {
            break;
        }
        run.step(&mut input);
        run.note();
    }
    // Nothing more arrives. Three tries at most 10 s apart, and a queue of
    // 64 neighbors for 10 tries a second, are over in a minute.
    let end = run.w.now + 60 * run.w.second;
    run.w.run(end);
    run.note();
    assert_eq!(run.w.waiting(), 0, "datagrams wait forever");
    run.met.into_iter().collect()
}

// ---- Seeds -------------------------------------------------------------

/// Writes an input.
struct Script(Vec<u8>);

impl Script {
    /// `how` is [`run`]'s first octet.
    fn new(how: u8) -> Self {
        Self([how, 1].to_vec())
    }

    fn add(mut self, step: u8, how: u8, rest: &[u8]) -> Self {
        self.0.push(step | how << 3);
        self.0.extend(rest);
        self
    }

    fn raw(self, frame: &[u8]) -> Self {
        let length = (frame.len() as u16).to_be_bytes();
        self.add(RAW, 0, &[&length, frame].concat())
    }

    fn ms(self, ms: u16) -> Self {
        self.add(CLOCK, 1, &ms.to_be_bytes())
    }

    /// Goes to the next timer, so many times.
    fn timers(self, n: usize) -> Self {
        (0..n).fold(self, |s, _| s.add(CLOCK, 0, &[]))
    }

    fn send(self, whom: u8) -> Self {
        self.add(SEND, 0, &[whom])
    }

    /// New addresses are checked: a random wait of up to 1 s, the probe, and
    /// 1 s more.
    fn checked(self) -> Self {
        self.ms(1000).ms(500).ms(1000)
    }

    /// The addresses of router 0's prefix are in use, and its card is known.
    fn settled(self) -> Self {
        self.checked()
            .add(ANNOUNCE, 0, &[0, 0, 0])
            .checked()
            .send(0)
            .add(ANSWER, 0, &[2])
            .timers(2)
    }
}

/// The generated seeds: cases that a random input wouldn't find.
pub fn seeds() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |name: &str, s: Script| out.push((String::from(name), s.0));
    let many = |s: Script, n: u8, f: &dyn Fn(Script, u8) -> Script| (0..n).fold(s, f);

    for how in 0..32 {
        let s = Script::new(how).settled().send(1).send(6).timers(6);
        add(&format!("config-{how:02}"), s);
    }
    let good = good_frames();
    let s = good
        .iter()
        .fold(Script::new(0).settled(), |s, (_, f)| s.raw(f));
    add("good-frames", s.timers(10));
    for (i, part) in bad_frames().chunks(20).enumerate() {
        let s = part
            .iter()
            .fold(Script::new(0).settled(), |s, f| s.raw(&f.1));
        add(&format!("bad-frames-{i}"), s);
    }

    let s = Script::new(0)
        .checked()
        .send(6)
        .send(6)
        .add(ANSWER, 0, &[3]);
    add("cold-dial", s.send(6).timers(4));
    let s = many(Script::new(0).settled(), 16, &|s, _| s.timers(1).send(6));
    add("dead-peer", s);
    let s = Script::new(0).settled();
    let s = (0..24).fold(s, |s, how| match how & 2 {
        0 => s.add(SEND, how, &[0]),
        _ => s.add(SEND, how, &[0, how / 4]),
    });
    let s = (0..8).fold(s, |s, whom| s.send(whom));
    let s = s.add(SEND, 2, &[0, 7]).add(SEND, 2, &[5, 1]);
    add("sends", s);
    let strangers = |s: Script, n: u8| s.add(STRANGER, 1, &[0, n]).ms(20);
    add("strangers", many(Script::new(0).settled(), 90, &strangers));
    let s = many(Script::new(0).settled(), 80, &|s, n| s.send(128 + n));
    add("neighbors-80", s.timers(40));
    // 60 that answered once and then are quiet, and a stranger.
    let s = many(Script::new(0).checked(), 60, &|s, n| {
        s.send(n + 6).timers(1).add(ANSWER, 0, &[n + 2])
    });
    let s = s.add(CLOCK, 2, &[70]).add(STRANGER, 0, &[0, 9]);
    add("neighbors-60-quiet", s.timers(4));
    // The longest wait that a query can name, and then short ones.
    let asks = |s: Script, n: u8| {
        let code = [0xffff, 10_000, 1000, 0][usize::from(n % 4)];
        s.raw(&query_frame(query(code, Ipv6Addr::UNSPECIFIED, &[])).octets())
            .timers(usize::from(n % 3))
    };
    add("queries", many(Script::new(0).settled(), 40, &asks));
    let s = many(Script::new(0).checked(), 12, &|s, n| {
        s.add(ANNOUNCE, 0, &[n + 1, n + 1, 0])
    });
    add("forged-routers", s.timers(30).settled());
    let s = many(Script::new(0).settled(), 8, &|s, n| {
        s.add(ANNOUNCE, 0, &[0, n + 1, n])
    });
    add("prefixes", s.ms(2000).add(CLOCK, 2, &[70]).timers(20));
    let s = Script::new(0).settled().add(ANNOUNCE, 1, &[0, 0, 0]);
    add("router-says-goodbye", s.send(0).timers(4));
    // The lines of the first minute are used up.
    let s = Script::new(0).settled().add(CLOCK, 2, &[61]);
    let s = s.add(ANNOUNCE, 4, &[1, 1, 1]);
    add("managed", s.timers(4));

    // DHCPv6: M, and a prefix that isn't for addresses of our own making.
    let managed = |how| {
        let s = Script::new(how).checked().checked();
        s.add(ANNOUNCE, 4 | 16, &[0, 0, 0]).send(0)
    };
    // Time goes on in small steps, since each timer needs one, and the router
    // answers when it is asked.
    let on = |s: Script, ms: u16| s.ms(ms).add(ANSWER, 8, &[2]);
    let says = |s: Script, how, rest: &[u8]| s.add(CHANGE, SERVER_SAYS + how, rest);
    // T1 of 30 s, T2 of 60 s and 120 s in all, with name servers.
    let gives = |s: Script, what| says(s, 0, &[what, 1, 0x10]);
    let served = |s: Script, n: u8| many(s, n, &|s, _| gives(on(s, 200), 0));
    let leased = |how| served(managed(how), 22);
    for how in [0, 4, 8] {
        let s = leased(how).send(0).send(1);
        let s = served(many(s, 14, &|s, _| on(s, 2000)), 4);
        // Another address in its place.
        let s = many(s, 14, &|s, _| on(s, 2000));
        let s = says(on(s, 1000), 0, &[1, 1, 0x80]);
        add(
            &format!("leased-{how}"),
            many(s, 10, &|s, _| on(s, 250)).send(0),
        );
    }
    add(
        "no-server",
        many(managed(0), 60, &|s, _| on(s, 400)).send(0),
    );
    add("lease-ends", many(leased(0), 60, &|s, _| on(s, 2500)));
    // A server that forgot us, one that takes the address back, and a claim.
    let late = |s: Script| many(s, 32, &|s, _| on(s, 1000));
    let s = says(late(leased(0)), 0, &[0, 1, 12]);
    add("lease-forgotten", served(s, 10));
    let s = says(late(leased(0)), 0, &[0, 13, 0]);
    add("lease-taken-back", many(s, 20, &|s, _| on(s, 1000)));
    // Its probe comes again with another number in it, as from another node.
    let s = many(managed(0), 24, &|s, _| {
        gives(s.ms(200).add(AGAIN, 16, &[0, 82, 0x55]), 0)
    });
    add("lease-claimed", many(s, 20, &|s, _| on(s, 500)));
    // Router 0 has addresses of our own making, and router 1 a server that gives
    // a peer's. The peer is called while that is checked, and later.
    for n in [6, 24] {
        let s = Script::new(0).settled();
        let s = s.add(ANNOUNCE, 4 | 16, &[1, 1, 0]);
        let s = many(s, n, &|s, _| gives(on(s, 200), 254));
        let s = many(s.send(0), 24, &|s, _| gives(on(s, 1000), 254));
        add(&format!("lease-hides-{n}"), s.send(0).timers(4));
    }
    // Router 0 falls silent, and router 1 is in another network.
    let s = leased(0).add(ANNOUNCE, 4 | 16, &[1, 1, 0]);
    let s = s.timers(2).add(ANSWER, 8, &[3]);
    let s = many(s, 70, &|s, _| s.ms(1000));
    add("another-network", served(s, 40));
    // Every answer to each of the questions.
    for (i, start) in [managed(0), served(managed(0), 9), late(leased(0))]
        .into_iter()
        .enumerate()
    {
        let s = many(start, 36, &|s, n| {
            says(on(s, 700), n % 8, &[n, n / 2, n.rotate_left(3)])
        });
        add(&format!("answers-{i}"), s.timers(8));
    }
    let settings = |s: Script| s.add(ANNOUNCE, 8, &[0, 0, 1]);
    let s = settings(Script::new(0).checked().checked()).send(0);
    let s = many(s, 8, &|s, _| says(on(s, 200), 0, &[1, 0, 0x50]));
    let s = settings(s.add(CLOCK, 2, &[250])).add(CLOCK, 2, &[250]);
    add("settings", settings(s).add(CLOCK, 2, &[120]).timers(8));
    // A prefix of our own in the middle of a search, and no router.
    let s = on(on(on(managed(0), 400), 400), 400);
    let s = served(s.add(ANNOUNCE, 4, &[0, 0, 0]), 10);
    let s = s.add(ANNOUNCE, 1, &[0, 0, 0]).timers(4);
    add(
        "managed-and-gone",
        s.add(ANNOUNCE, 20, &[1, 1, 0]).timers(8),
    );

    let claim = |s: Script, _: u8| s.ms(1500).raw(&claim_frame(OURS).octets());
    add("claims", many(Script::new(0), 12, &claim));
    add("claims-fixed", many(Script::new(4), 12, &claim));
    let s = many(Script::new(0), 8, &|s, _| {
        s.timers(1).raw(&claim_frame(OURS).octets())
    });
    add(
        "claims-while-tentative",
        s.add(CLOCK, 2, &[250]).timers(4).add(CLOCK, 3, &[4, 0]),
    );
    let s = many(Script::new(0), 16, &|s, n| {
        s.timers(1).add(AGAIN, n % 4, &[])
    });
    add("loops", s);
    let s = many(Script::new(0).settled(), 16, &|s, n| {
        s.add(AGAIN, 16 | n, &[0, 11, 9])
    });
    add("echoes-with-another-card", s);

    let s = Script::new(0).settled().send(6);
    let s = (0..6).fold(s, |s, how| {
        s.add(CHANGE, how, &[]).send(6).checked().send(6)
    });
    add(
        "changes",
        s.add(CHANGE, 4, &[]).add(CHANGE, 0, &[]).settled(),
    );
    let s = Script::new(0).settled().add(CLOCK, 3, &[0xff, 0xff]);
    add("slept", s.add(CLOCK, 3, &[0xff, 0xff]).settled());
    add(
        "steps-200",
        many(Script::new(1).settled(), 200, &|s, n| {
            s.add(n % 8, n / 8, &[n, n / 3])
        }),
    );
    #[cfg(feature = "time-flows")]
    {
        // Every step with them, before there is a router and after it. The name
        // server of `announced` is behind it.
        let all = |s: Script| {
            many(s, 12, &|s, how| {
                many(s, 12, &|s, n| {
                    s.add(CHANGE, TIME_DOES + how, &[n * 11, n % 3])
                })
                .timers(1)
            })
        };
        // `settled` has an answer without the flag that says "router".
        let routed = || {
            let s = Script::new(HAS_TIME).checked();
            let s = s.add(ANNOUNCE, 0, &[0, 0, 0]).checked().send(0);
            s.add(ANSWER, 8, &[2]).timers(2)
        };
        let s = Script::new(HAS_TIME).checked();
        add("time-without-a-router", all(s).timers(8));
        let s = all(routed());
        add("time-with-a-router", s.timers(8));
        // Each kind of packet that comes for it, and what doesn't fit.
        let s = many(routed(), 64, &|s, n| {
            s.add(CHANGE, TIME_DOES + 6 + n % 2, &[n / 2, 1])
        });
        add("time-packets", s);
        // The network server's flow waits for a peer meanwhile.
        let s = many(routed(), 60, &|s, n| {
            s.send(128 + n).add(CHANGE, TIME_DOES + 2 + n % 2, &[0, n])
        });
        add("time-and-neighbors", s.timers(20));
    }
    let mut longest = Script::new(0).settled();
    while longest.0.len() < INPUT_MAX {
        longest = longest.raw(&good[good.len() - 1].1);
    }
    longest.0.truncate(INPUT_MAX);
    add("longest-input", longest);
    out
}
