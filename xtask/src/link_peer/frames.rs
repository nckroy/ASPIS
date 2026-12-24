// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The link peer's own reader and writer of frames.

use std::net::Ipv6Addr;

pub type Mac = [u8; 6];

pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub const ALL_NODES_CARD: Mac = [0x33, 0x33, 0, 0, 0, 1];

pub const ETHER: usize = 14;
pub const IPV6: usize = 40;
pub const UDP: u8 = 17;
pub const ICMPV6: u8 = 58;
pub const ECHO_REQUEST: u8 = 128;
pub const ECHO_REPLY: u8 = 129;
pub const ROUTER_SOLICITATION: u8 = 133;
pub const ANNOUNCEMENT: u8 = 134;
pub const SOLICITATION: u8 = 135;
pub const ADVERTISEMENT: u8 = 136;

/// The octets of an IPv6 packet's upper layer, and who sent it to whom.
pub struct Packet<'a> {
    pub card: Mac,
    pub to_card: Mac,
    pub from: Ipv6Addr,
    pub to: Ipv6Addr,
    pub hop_limit: u8,
    pub next: u8,
    pub upper: &'a [u8],
}

/// What a frame is.
pub enum Read<'a> {
    Packet(Packet<'a>),
    /// It holds IPv6, and its length isn't the packet's.
    Cut,
    /// It holds something else.
    Other,
}

pub fn ip(octets: &[u8]) -> Option<Ipv6Addr> {
    Some(Ipv6Addr::from(<[u8; 16]>::try_from(octets).ok()?))
}

pub fn u16_at(octets: &[u8], at: usize) -> Option<u16> {
    let two = octets.get(at..at + 2)?;
    Some(u16::from_be_bytes(two.try_into().ok()?))
}

/// Reads a frame's headers.
pub fn read(frame: &[u8]) -> Read<'_> {
    if u16_at(frame, 12) != Some(0x86dd) {
        return Read::Other;
    }
    packet_of(frame).map_or(Read::Cut, Read::Packet)
}

fn packet_of(frame: &[u8]) -> Option<Packet<'_>> {
    let length = usize::from(u16_at(frame, ETHER + 4)?);
    if ETHER + IPV6 + length != frame.len() {
        return None;
    }
    Some(Packet {
        to_card: frame.get(..6)?.try_into().ok()?,
        card: frame.get(6..12)?.try_into().ok()?,
        next: *frame.get(ETHER + 6)?,
        hop_limit: *frame.get(ETHER + 7)?,
        from: ip(frame.get(ETHER + 8..ETHER + 24)?)?,
        to: ip(frame.get(ETHER + 24..ETHER + 40)?)?,
        upper: frame.get(ETHER + IPV6..)?,
    })
}

/// Who sends a packet to whom: the two cards, and the two addresses.
pub type Way = ((Mac, Mac), (Ipv6Addr, Ipv6Addr));

/// A frame around `body`, whose checksum is 0 and is filled in.
pub fn packet((cards, ends): Way, next: u8, hop_limit: u8, body: Vec<u8>) -> Vec<u8> {
    behind((cards, ends), hop_limit, next, &[], next, body)
}

/// The same with `extensions` before the upper layer `next`: the headers'
/// octets, the first of which is a header of the kind `first`.
pub fn behind(
    ((from_card, to_card), (from, to)): Way,
    hop_limit: u8,
    first: u8,
    extensions: &[u8],
    next: u8,
    mut body: Vec<u8>,
) -> Vec<u8> {
    let sum = match (next, checksum(from, to, next, &body)) {
        // Zero says that a datagram has none (RFC 8200, section 8.1).
        (UDP, 0) => 0xffff,
        (_, sum) => sum,
    };
    let at = if next == UDP { 6 } else { 2 };
    body[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    let length = extensions.len() + body.len();
    let mut f = Vec::with_capacity(ETHER + IPV6 + length);
    f.extend(to_card);
    f.extend(from_card);
    f.extend([0x86, 0xdd]);
    f.extend([0x60, 0, 0, 0]);
    f.extend((length as u16).to_be_bytes());
    f.extend([first, hop_limit]);
    f.extend(from.octets());
    f.extend(to.octets());
    f.extend(extensions);
    f.extend(body);
    f
}

/// The checksum of ICMPv6 and UDP (RFC 8200, section 8.1).
fn checksum(from: Ipv6Addr, to: Ipv6Addr, next: u8, body: &[u8]) -> u16 {
    let length = (body.len() as u32).to_be_bytes();
    let (from, to) = (from.octets(), to.octets());
    let parts: [&[u8]; 5] = [&from, &to, &length, &[0, 0, 0, next], body];
    let pairs = parts.iter().flat_map(|p| p.chunks(2));
    let mut sum: u32 = pairs
        .map(|p| u32::from(p[0]) << 8 | u32::from(*p.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A datagram's header and data, for [`packet`].
pub fn udp(from: u16, to: u16, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + data.len());
    body.extend(from.to_be_bytes());
    body.extend(to.to_be_bytes());
    body.extend((8 + data.len() as u16).to_be_bytes());
    body.extend([0, 0]);
    body.extend(data);
    body
}

/// An echo request's body (RFC 4443, section 4.1).
pub fn echo_request(id: u16, number: u16, data: &[u8]) -> Vec<u8> {
    let mut body = vec![ECHO_REQUEST, 0, 0, 0];
    body.extend(id.to_be_bytes());
    body.extend(number.to_be_bytes());
    body.extend(data);
    body
}

/// The flags of an advertisement (RFC 4861, section 4.4): its sender is a
/// router, it was asked for, and it replaces what the node knew.
pub const IS_ROUTER: u8 = 0x80;
pub const ASKED_FOR: u8 = 0x40;
pub const REPLACES: u8 = 0x20;

/// An advertisement's body: the address `target` is at the card `card`.
pub fn advertisement(flags: u8, target: Ipv6Addr, card: Mac) -> Vec<u8> {
    let mut body = vec![ADVERTISEMENT, 0, 0, 0, flags, 0, 0, 0];
    body.extend(target.octets());
    body.extend([2, 1]);
    body.extend(card);
    body
}

/// A solicitation's body: who has `target`, asks the card `card`.
pub fn solicitation(target: Ipv6Addr, card: Mac) -> Vec<u8> {
    let mut body = vec![SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
    body.extend(target.octets());
    body.extend([1, 1]);
    body.extend(card);
    body
}

/// What a router says of itself (RFC 4861, section 4.2), before its options.
#[derive(Clone, Copy)]
pub struct Says {
    pub hop_limit: u8,
    /// [`MANAGED`] or [`OTHER`].
    pub flags: u8,
    pub lifetime: u16,
}

pub const MANAGED: u8 = 0x80;
pub const OTHER: u8 = 0x40;

impl Says {
    /// The hop limit to start with, a default router for half an hour, and
    /// nothing about DHCPv6.
    pub const PLAIN: Says = Says {
        hop_limit: 64,
        flags: 0,
        lifetime: 1800,
    };

    /// The body of an announcement with these options. It says nothing about
    /// the two timers.
    pub fn with(self, options: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![ANNOUNCEMENT, 0, 0, 0, self.hop_limit, self.flags];
        body.extend(self.lifetime.to_be_bytes());
        body.extend([0; 8]);
        body.extend(options.concat());
        body
    }
}

/// The router's card.
pub fn card_option(card: Mac) -> Vec<u8> {
    [&[1, 1][..], &card].concat()
}

pub fn mtu_option(mtu: u32) -> Vec<u8> {
    [&[5, 1, 0, 0][..], &mtu.to_be_bytes()].concat()
}

/// A name server, for so many seconds (RFC 8106, section 5.1).
pub fn names_option(server: Ipv6Addr, lifetime: u32) -> Vec<u8> {
    [
        &[25, 3, 0, 0][..],
        &lifetime.to_be_bytes(),
        &server.octets(),
    ]
    .concat()
}

/// Of a prefix: its addresses are on the link, and a node makes its own
/// there.
pub const ON_LINK: u8 = 0x80;
pub const AUTONOMOUS: u8 = 0x40;

/// A prefix, for how long it is valid and preferred, in seconds.
pub fn prefix_option(
    prefix: Ipv6Addr,
    length: u8,
    flags: u8,
    (valid, preferred): (u32, u32),
) -> Vec<u8> {
    let mut o = vec![3, 4, length, flags];
    o.extend(valid.to_be_bytes());
    o.extend(preferred.to_be_bytes());
    o.extend([0; 4]);
    o.extend(prefix.octets());
    o
}
