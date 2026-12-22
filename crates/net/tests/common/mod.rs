// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the stack's tests share: a node on a link, and frames for it.
#![allow(dead_code)] // Each test file uses its own part of it.

use core::net::Ipv6Addr;

use aspis_net::{
    Mac,
    addr::Prefix,
    stack::{Config, Sent},
    testing::{
        Frame, NODES, OUR_MAC, announcement,
        dhcp::Sent as Question,
        group_of, icmp, link_option, neighbor, prefix_option,
        watch::{Seen, Watched},
    },
};

/// A clock with a round number of counts, so that times are easy to read.
pub const SECOND: u64 = 1000;

pub fn ip(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

pub fn mac(n: u8) -> Mac {
    Mac([2, 0, 0, 0, 1, n])
}

/// The link-local address of a neighbor.
pub fn near(n: u8) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n.into())
}

pub fn config() -> Config {
    Config {
        counts: SECOND,
        address: None,
        gateway: None,
    }
}

pub fn fixed(address: &str, length: u8, gateway: Option<&str>) -> Config {
    let own = ip(address);
    Config {
        address: Some((own, Prefix::new(own, length).unwrap())),
        gateway: gateway.map(ip),
        ..config()
    }
}

/// A node whose link came up at 0, with nothing done yet.
pub fn started(config: Config) -> Watched {
    let mut w = Watched::new(config, None, OUR_MAC, 1);
    w.up(0);
    w
}

/// A node 3 s after its link came up: its own addresses are in use, and what
/// it sent for them is forgotten.
pub fn settled(config: Config) -> Watched {
    let mut w = started(config);
    w.run(3 * SECOND);
    assert!(w.link_local().is_some());
    w.frames.clear();
    w
}

/// An advertisement of `target` from `from`: with S and O if `asked`.
pub fn advert(target: Ipv6Addr, from: Mac, to: Ipv6Addr, flags: u8) -> Vec<u8> {
    let packet = neighbor(136, flags, target, &link_option(2, from));
    Frame::new(to, 255, 58, packet)
        .from(target)
        .with(|f| f.from = from)
        .octets()
}

/// The answer to our solicitation.
pub fn answer(w: &Watched, target: Ipv6Addr, from: Mac) -> Vec<u8> {
    advert(target, from, w.used().next().unwrap(), 0x60)
}

/// The answer of a router.
pub fn router_answer(w: &Watched, target: Ipv6Addr, from: Mac) -> Vec<u8> {
    advert(target, from, w.used().next().unwrap(), 0xe0)
}

/// Another node says to everybody that it has `target`.
pub fn claim(target: Ipv6Addr, from: Mac) -> Vec<u8> {
    advert(target, from, NODES, 0x20)
}

/// Another node's check of `target`, with a nonce of 6 times `nonce`.
pub fn probe(target: Ipv6Addr, from: Mac, nonce: u8) -> Vec<u8> {
    let packet = neighbor(135, 0, target, &[&[14, 1][..], &[nonce; 6]].concat());
    Frame::new(group_of(target), 255, 58, packet)
        .from(Ipv6Addr::UNSPECIFIED)
        .with(|f| f.from = from)
        .octets()
}

/// A node at `source` looks for `target`.
pub fn look(target: Ipv6Addr, source: Ipv6Addr, from: Mac) -> Vec<u8> {
    let packet = neighbor(135, 0, target, &link_option(1, from));
    Frame::new(group_of(target), 255, 58, packet)
        .from(source)
        .with(|f| f.from = from)
        .octets()
}

/// Router `n`'s announcement, with its lifetime and options.
pub fn announce(n: u8, lifetime: u16, options: &[u8]) -> Vec<u8> {
    let all = [link_option(1, mac(n)), options.to_vec()].concat();
    let mut packet = announcement(0, &all);
    packet[6..8].copy_from_slice(&lifetime.to_be_bytes());
    Frame::new(NODES, 255, 58, packet)
        .from(near(n))
        .with(|f| f.from = mac(n))
        .octets()
}

/// A prefix of 64 bits, on the link and for addresses, for a day.
pub fn prefix(text: &str) -> Vec<u8> {
    prefix_option(ip(text), 64, 0xc0, 86_400, 14_400)
}

/// A datagram from `remote` to one of our addresses.
pub fn datagram(remote: Ipv6Addr, local: Ipv6Addr, from: Mac, data: &[u8]) -> Vec<u8> {
    let packet = aspis_net::testing::udp(4000, 51515, data);
    Frame::new(local, 64, 17, packet)
        .from(remote)
        .with(|f| f.from = from)
        .octets()
}

/// An echo request.
pub fn echo(remote: Ipv6Addr, local: Ipv6Addr, from: Mac, data: &[u8]) -> Vec<u8> {
    let body = [&[1, 2, 3, 4][..], data].concat();
    Frame::new(local, 64, 58, icmp(128, 0, &body))
        .from(remote)
        .with(|f| f.from = from)
        .octets()
}

/// Router `n`'s announcement with flags: 0x80 says that addresses come from
/// DHCPv6 (M), and 0x40 that other settings do (O).
pub fn flagged(n: u8, flags: u8, options: &[u8]) -> Vec<u8> {
    let all = [link_option(1, mac(n)), options.to_vec()].concat();
    Frame::new(NODES, 255, 58, announcement(flags, &all))
        .from(near(n))
        .with(|f| f.from = mac(n))
        .octets()
}

/// A prefix of 64 bits that is on the link, and not for addresses of the
/// node's own making.
pub fn on_link(text: &str) -> Vec<u8> {
    prefix_option(ip(text), 64, 0x80, 86_400, 14_400)
}

/// Goes on to `until`. The routers `alive` answer when they are asked, and
/// `server` answers each question to a DHCPv6 server at most once. Gives what
/// the node sent. It panics after 2,000 rounds.
pub fn live(
    w: &mut Watched,
    until: u64,
    alive: &[u8],
    mut server: impl FnMut(&Watched, &Question) -> Option<Vec<u8>>,
) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    let mut heard = w.questions.len();
    for _ in 0..2000 {
        let frames = taken(w);
        for target in asked(&frames) {
            for n in alive.iter().filter(|n| near(**n) == target) {
                let now = w.now;
                w.frame(&router_answer(w, target, mac(*n)), now);
            }
        }
        all.extend(frames);
        if let Some((_, question)) = w.questions.get(heard).cloned() {
            heard += 1;
            if let Some(frame) = server(w, &question) {
                w.frame(&frame, w.now);
            }
            continue;
        }
        if !w.frames.is_empty() {
            continue;
        }
        match w.stack.next() {
            Some(at) if at <= until => w.tick(at.max(w.now)),
            _ => {
                w.now = until;
                return all;
            }
        }
    }
    panic!("no end before {until}");
}

/// The frames that it sent since the last call of this.
pub fn taken(w: &mut Watched) -> Vec<Vec<u8>> {
    std::mem::take(&mut w.frames)
}

/// The targets of the solicitations among `frames`, probes for duplicates
/// not counted.
pub fn asked(frames: &[Vec<u8>]) -> Vec<Ipv6Addr> {
    let seen = frames.iter().map(|f| Seen::new(f));
    let asked = seen.filter(|s| s.kind == Some(135) && !s.is_probe());
    asked.map(|s| s.target()).collect()
}

/// The datagrams among `frames`: where the frame went, from which address,
/// and the data.
pub fn datagrams(frames: &[Vec<u8>]) -> Vec<(Mac, Ipv6Addr, Vec<u8>)> {
    let seen = frames.iter().map(|f| Seen::new(f));
    let sent = seen.filter(|s| s.kind.is_none());
    sent.map(|s| (s.to, s.source, s.packet[8..].to_vec()))
        .collect()
}

pub fn count_of(frames: &[Vec<u8>], kind: u8) -> usize {
    let seen = frames.iter().map(|f| Seen::new(f));
    seen.filter(|s| s.kind == Some(kind)).count()
}

/// Makes `remote` a neighbor that answered, at `from`.
pub fn meet(w: &mut Watched, remote: Ipv6Addr, from: Mac) {
    let now = w.now;
    assert_eq!(w.call(remote, now), Sent::Parked);
    w.tick(now);
    let frame = answer(w, remote, from);
    w.frame(&frame, now);
    assert_eq!(w.call(remote, now), Sent::Out);
}
