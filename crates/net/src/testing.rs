// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! For tests and the fuzz workspace: a second writer of frames, good and
//! bad, and a table of bad ones.
//!
//! It shares no code with the codec, so a mistake in one shows against the
//! other. Everything here is octets put together by hand from the RFCs, and
//! it may panic.

#![allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs,
    reason = "test code"
)]

extern crate alloc;

pub mod dhcp;
pub mod script;
pub mod watch;
pub mod world;

use alloc::{vec, vec::Vec};
use core::net::Ipv6Addr;

use crate::{Address, Dropped, Local, Mac};

pub const OUR_MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x01]);
pub const PEER_MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x02]);
/// Our link-local address.
pub const OURS: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x11, 0x1111);
/// Our global address.
pub const GLOBAL: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0x22, 0x2222);
/// An address of ours that is still being checked.
pub const TENTATIVE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0x33, 0x3333);
/// A neighbor and router.
pub const PEER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x44, 0x4444);
/// A node somewhere else.
pub const FAR: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1);
pub const NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// The addresses that every frame here is checked against.
pub const ADDRESSES: [Address; 3] = [
    Address {
        ip: OURS,
        tentative: false,
    },
    Address {
        ip: GLOBAL,
        tentative: false,
    },
    Address {
        ip: TENTATIVE,
        tentative: true,
    },
];

/// The link that every frame here is checked against.
pub const LOCAL: Local<'static> = Local {
    mac: OUR_MAC,
    max_frame: 1514,
    addresses: &ADDRESSES,
};

/// The solicited-node group of `ip`, and a group's Ethernet address.
pub fn group_of(ip: Ipv6Addr) -> Ipv6Addr {
    let o = ip.octets();
    let low = u16::from_be_bytes([o[14], o[15]]);
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00 | u16::from(o[13]), low)
}

pub fn group_mac(group: Ipv6Addr) -> Mac {
    let o = group.octets();
    Mac([0x33, 0x33, o[12], o[13], o[14], o[15]])
}

/// A checksum, one octet at a time (RFC 1071).
fn sum(octets: &[u8]) -> u16 {
    let (mut high, mut low) = (0u32, 0u32);
    for (i, o) in octets.iter().enumerate() {
        *(if i % 2 == 0 { &mut high } else { &mut low }) += u32::from(*o);
    }
    let mut all = high * 256 + low;
    while all > 0xffff {
        all = all % 0x1_0000 + all / 0x1_0000;
    }
    all as u16
}

/// The checksum of an upper layer's packet, whose own field counts too.
pub fn checksum(source: Ipv6Addr, destination: Ipv6Addr, next: u8, packet: &[u8]) -> u16 {
    let mut all = Vec::new();
    all.extend(source.octets());
    all.extend(destination.octets());
    all.extend((packet.len() as u32).to_be_bytes());
    all.extend([0, 0, 0, next]);
    all.extend(packet);
    0xffff - sum(&all)
}

/// A frame before it is put together. Each field can be set to something
/// wrong.
#[derive(Clone, Debug)]
pub struct Frame {
    pub to: Mac,
    pub from: Mac,
    pub ether_type: u16,
    pub first_word: u32,
    /// None for the right one.
    pub payload_length: Option<u16>,
    pub hop_limit: u8,
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    /// Extension headers: each a number, and what comes after its own
    /// next-header octet.
    pub extensions: Vec<(u8, Vec<u8>)>,
    /// The number of the upper layer.
    pub upper: u8,
    pub packet: Vec<u8>,
    /// Whether the checksum is worked out. Otherwise the packet stays as it
    /// is.
    pub sum: bool,
    /// Octets after the packet.
    pub padding: Vec<u8>,
}

impl Frame {
    /// A frame from the peer to `destination`, with a right checksum.
    pub fn new(destination: Ipv6Addr, hop_limit: u8, upper: u8, packet: Vec<u8>) -> Self {
        Self {
            to: if destination.is_multicast() {
                group_mac(destination)
            } else {
                OUR_MAC
            },
            from: PEER_MAC,
            ether_type: 0x86dd,
            first_word: 0x6000_0000,
            payload_length: None,
            hop_limit,
            source: PEER,
            destination,
            extensions: Vec::new(),
            upper,
            packet,
            sum: true,
            padding: Vec::new(),
        }
    }

    pub fn from(mut self, source: Ipv6Addr) -> Self {
        self.source = source;
        self
    }

    pub fn hops(mut self, hop_limit: u8) -> Self {
        self.hop_limit = hop_limit;
        self
    }

    pub fn extension(mut self, kind: u8, rest: &[u8]) -> Self {
        self.extensions.push((kind, rest.to_vec()));
        self
    }

    /// Changes anything.
    pub fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }

    pub fn octets(&self) -> Vec<u8> {
        let mut packet = self.packet.clone();
        let place = if self.upper == 17 { 6 } else { 2 };
        if self.sum && packet.len() >= place + 2 {
            packet[place..place + 2].fill(0);
            // A UDP packet's own length says how much of it counts.
            let end = match self.upper {
                17 => usize::from(u16::from_be_bytes([packet[4], packet[5]])).min(packet.len()),
                _ => packet.len(),
            };
            let mut sum = checksum(self.source, self.destination, self.upper, &packet[..end]);
            if self.upper == 17 && sum == 0 {
                sum = 0xffff;
            }
            packet[place..place + 2].copy_from_slice(&sum.to_be_bytes());
        }
        let mut payload = Vec::new();
        for (i, (_, rest)) in self.extensions.iter().enumerate() {
            payload.push(self.extensions.get(i + 1).map_or(self.upper, |e| e.0));
            payload.extend(rest);
        }
        payload.extend(packet);

        let mut out = Vec::new();
        out.extend(self.to.0);
        out.extend(self.from.0);
        out.extend(self.ether_type.to_be_bytes());
        out.extend(self.first_word.to_be_bytes());
        let length = self.payload_length.unwrap_or(payload.len() as u16);
        out.extend(length.to_be_bytes());
        out.push(self.extensions.first().map_or(self.upper, |e| e.0));
        out.push(self.hop_limit);
        out.extend(self.source.octets());
        out.extend(self.destination.octets());
        out.extend(payload);
        out.extend(&self.padding);
        out
    }
}

/// An ICMPv6 message with a checksum of 0.
pub fn icmp(kind: u8, code: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, code, 0, 0];
    out.extend(body);
    out
}

/// A TCP segment with these ports, no options and no checksum yet, which
/// [`repair`] makes right.
#[cfg(feature = "time-flows")]
pub fn tcp(source_port: u16, destination_port: u16, data: &[u8]) -> Vec<u8> {
    let mut out = source_port.to_be_bytes().to_vec();
    out.extend(destination_port.to_be_bytes());
    out.extend([1, 2, 3, 4, 5, 6, 7, 8, 0x50, 0x18, 0x40, 0, 0, 0, 0, 0]);
    out.extend(data);
    out
}

/// A UDP packet with a checksum of 0.
pub fn udp(source_port: u16, destination_port: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(source_port.to_be_bytes());
    out.extend(destination_port.to_be_bytes());
    out.extend((8 + data.len() as u16).to_be_bytes());
    out.extend([0, 0]);
    out.extend(data);
    out
}

/// A neighbor's solicitation (135) or advertisement (136).
pub fn neighbor(kind: u8, flags: u8, target: Ipv6Addr, options: &[u8]) -> Vec<u8> {
    let mut body = vec![flags, 0, 0, 0];
    body.extend(target.octets());
    body.extend(options);
    icmp(kind, 0, &body)
}

/// An option that holds a hardware address.
pub fn link_option(kind: u8, mac: Mac) -> Vec<u8> {
    let mut out = vec![kind, 1];
    out.extend(mac.0);
    out
}

/// A router's announcement, with flags M and O, a lifetime of 1,800 s, a
/// reachable time of 30 s and a retransmission time of 1 s.
pub fn announcement(flags: u8, options: &[u8]) -> Vec<u8> {
    let mut body = vec![64, flags];
    body.extend(1800u16.to_be_bytes());
    body.extend(30_000u32.to_be_bytes());
    body.extend(1000u32.to_be_bytes());
    body.extend(options);
    icmp(134, 0, &body)
}

/// A prefix option.
pub fn prefix_option(
    prefix: Ipv6Addr,
    length: u8,
    flags: u8,
    valid: u32,
    preferred: u32,
) -> Vec<u8> {
    let mut out = vec![3, 4, length, flags];
    out.extend(valid.to_be_bytes());
    out.extend(preferred.to_be_bytes());
    out.extend([0; 4]);
    out.extend(prefix.octets());
    out
}

/// The options of an ordinary announcement: the router's card, an MTU, a
/// prefix of 64 bits and one DNS server.
pub fn announced() -> Vec<u8> {
    let mut out = link_option(1, PEER_MAC);
    out.extend([5, 1, 0, 0, 0, 0, 0x05, 0xdc]);
    out.extend(prefix_option(GLOBAL, 64, 0xc0, 86_400, 14_400));
    out.extend([25, 3, 0, 0, 0, 0, 0x07, 0x08]);
    out.extend(FAR.octets());
    out
}

/// A multicast query of version 2 for `group`, with sources.
pub fn query(code: u16, group: Ipv6Addr, sources: &[Ipv6Addr]) -> Vec<u8> {
    let mut body = code.to_be_bytes().to_vec();
    body.extend([0, 0]);
    body.extend(group.octets());
    body.extend([2, 125]);
    body.extend((sources.len() as u16).to_be_bytes());
    for source in sources {
        body.extend(source.octets());
    }
    icmp(130, 0, &body)
}

/// The rest of a hop-by-hop header with the router alert for multicast
/// listeners.
pub const ALERT: [u8; 7] = [0, 5, 2, 0, 0, 1, 0];
/// The rest of an options header of 8 octets that holds only padding.
pub const PADDING: [u8; 7] = [0, 1, 4, 0, 0, 0, 0];

pub fn solicitation_frame() -> Frame {
    let packet = neighbor(135, 0, OURS, &link_option(1, PEER_MAC));
    Frame::new(group_of(OURS), 255, 58, packet)
}

/// A probe for our tentative address, with a nonce.
pub fn probe_frame() -> Frame {
    let packet = neighbor(135, 0, TENTATIVE, &[14, 1, 1, 2, 3, 4, 5, 6]);
    Frame::new(group_of(TENTATIVE), 255, 58, packet).from(Ipv6Addr::UNSPECIFIED)
}

pub fn advertisement_frame() -> Frame {
    let packet = neighbor(136, 0x60, PEER, &link_option(2, PEER_MAC));
    Frame::new(OURS, 255, 58, packet)
}

/// Another node says that it has our address `ip`, and sends that from it.
pub fn claim_frame(ip: Ipv6Addr) -> Frame {
    let packet = neighbor(136, 0x20, ip, &link_option(2, PEER_MAC));
    Frame::new(NODES, 255, 58, packet).from(ip)
}

pub fn announcement_frame(options: &[u8]) -> Frame {
    Frame::new(NODES, 255, 58, announcement(0, options))
}

pub fn query_frame(packet: Vec<u8>) -> Frame {
    Frame::new(NODES, 1, 58, packet).extension(0, &ALERT)
}

pub fn echo_frame(data: &[u8]) -> Frame {
    let mut body = vec![0x12, 0x34, 0, 7];
    body.extend(data);
    Frame::new(GLOBAL, 64, 58, icmp(128, 0, &body)).from(FAR)
}

pub fn datagram_frame(data: &[u8]) -> Frame {
    Frame::new(GLOBAL, 64, 17, udp(4000, 51515, data)).from(FAR)
}

/// Every kind of frame that is taken, by name.
pub fn good_frames() -> Vec<(&'static str, Vec<u8>)> {
    let groups = || query(1000, group_of(OURS), &[FAR, PEER]);
    let old_query = icmp(130, 0, &[&[0x27, 0x10, 0, 0][..], &[0; 16]].concat());
    vec![
        ("solicitation", solicitation_frame().octets()),
        (
            "solicitation-of-one-node",
            solicitation_frame()
                .with(|f| {
                    f.destination = OURS;
                    f.to = OUR_MAC;
                })
                .octets(),
        ),
        ("probe", probe_frame().octets()),
        ("advertisement", advertisement_frame().octets()),
        (
            "claim-of-a-tentative-address",
            claim_frame(TENTATIVE).octets(),
        ),
        ("claim-of-an-address-in-use", claim_frame(GLOBAL).octets()),
        ("announcement", announcement_frame(&announced()).octets()),
        (
            "announcement-with-no-options",
            announcement_frame(&[]).octets(),
        ),
        (
            "query",
            query_frame(query(1000, Ipv6Addr::UNSPECIFIED, &[])).octets(),
        ),
        ("query-of-sources", query_frame(groups()).octets()),
        ("query-of-version-1", query_frame(old_query).octets()),
        ("echo", echo_frame(b"abcdefg").octets()),
        ("datagram", datagram_frame(b"hello").octets()),
        ("datagram-of-nothing", datagram_frame(b"").octets()),
        (
            "datagram-after-options",
            datagram_frame(b"hello")
                .extension(0, &PADDING)
                .extension(60, &PADDING)
                .octets(),
        ),
        (
            "datagram-with-padding",
            datagram_frame(b"hello")
                .with(|f| f.padding = vec![0xee; 9])
                .octets(),
        ),
    ]
}

/// Bad frames, each with its name and the reason that must be given.
pub fn bad_frames() -> Vec<(&'static str, Vec<u8>, Dropped)> {
    let hello = || datagram_frame(b"hello");
    let to_ours = |packet| Frame::new(OURS, 255, 58, packet);
    let solicitation = |options: &[u8]| to_ours(neighbor(135, 0, OURS, options));
    let general = || query(1000, Ipv6Addr::UNSPECIFIED, &[]);
    let link = || link_option(1, PEER_MAC);
    let group_link = || link_option(1, Mac([0x03, 0, 0, 0, 0, 2]));
    let cut = |mut octets: Vec<u8>, length: usize| {
        octets.truncate(length);
        octets
    };
    // A packet of `n` octets of ICMPv6, whose checksum is right.
    let short_nd = |kind: u8, n: usize| Frame::new(OURS, 255, 58, icmp(kind, 0, &vec![0; n - 4]));
    use Dropped as D;
    vec![
        // Ethernet.
        ("an empty frame", vec![], D::FrameShort),
        ("13 octets", cut(hello().octets(), 13), D::FrameShort),
        (
            "a frame over the link's longest",
            datagram_frame(&[0; 1453]).octets(),
            D::FrameLong,
        ),
        (
            "for another card",
            hello().with(|f| f.to = PEER_MAC).octets(),
            D::EtherDestination,
        ),
        (
            "for every card",
            hello().with(|f| f.to = Mac([0xff; 6])).octets(),
            D::EtherDestination,
        ),
        (
            "for a group that we haven't joined",
            solicitation_frame()
                .with(|f| f.to = group_mac(group_of(FAR)))
                .octets(),
            D::EtherDestination,
        ),
        (
            "from a group's card",
            hello().with(|f| f.from = Mac([1, 0, 0, 0, 0, 1])).octets(),
            D::EtherSource,
        ),
        (
            "from card zero",
            hello().with(|f| f.from = Mac([0; 6])).octets(),
            D::EtherSource,
        ),
        (
            "IPv4",
            hello().with(|f| f.ether_type = 0x0800).octets(),
            D::EtherType,
        ),
        (
            "a VLAN tag",
            hello().with(|f| f.ether_type = 0x8100).octets(),
            D::EtherType,
        ),
        // The IPv6 header.
        ("no packet", cut(hello().octets(), 14), D::Ipv6Short),
        (
            "39 octets of packet",
            cut(hello().octets(), 53),
            D::Ipv6Short,
        ),
        (
            "version 4",
            hello().with(|f| f.first_word = 0x4500_0000).octets(),
            D::Version,
        ),
        (
            "a payload one octet longer than the frame",
            hello().with(|f| f.payload_length = Some(14)).octets(),
            D::PayloadLength,
        ),
        ("a cut frame", cut(hello().octets(), 60), D::PayloadLength),
        ("from a group", hello().from(NODES).octets(), D::SourceGroup),
        (
            "from ::1",
            hello().from(Ipv6Addr::LOCALHOST).octets(),
            D::SourceLoopback,
        ),
        (
            "from an IPv4 address",
            hello().from("::ffff:192.0.2.1".parse().unwrap()).octets(),
            D::SourceMapped,
        ),
        (
            "UDP to ::1",
            hello()
                .with(|f| f.destination = Ipv6Addr::LOCALHOST)
                .octets(),
            D::DestinationLoopback,
        ),
        (
            "to another node",
            hello().with(|f| f.destination = PEER).octets(),
            D::Destination,
        ),
        (
            "to ::",
            hello()
                .with(|f| f.destination = Ipv6Addr::UNSPECIFIED)
                .octets(),
            D::Destination,
        ),
        (
            "to a tentative address",
            hello().with(|f| f.destination = TENTATIVE).octets(),
            D::Destination,
        ),
        (
            "to every router",
            hello()
                .with(|f| f.destination = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2))
                .octets(),
            D::Destination,
        ),
        // Extension headers.
        (
            "five extension headers",
            (0..5)
                .fold(hello(), |f, _| f.extension(60, &PADDING))
                .octets(),
            D::ExtensionCount,
        ),
        (
            "264 octets of extension headers",
            hello()
                .extension(60, &[&[32][..], &[0; 262]].concat())
                .octets(),
            D::ExtensionOctets,
        ),
        (
            "264 octets of extension headers in two",
            hello()
                .extension(60, &[&[15][..], &[0; 126]].concat())
                .extension(60, &[&[16][..], &[0; 134]].concat())
                .octets(),
            D::ExtensionOctets,
        ),
        (
            "an extension header past the packet's end",
            hello().extension(60, &[9, 1, 4, 0, 0, 0, 0]).octets(),
            D::ExtensionCut,
        ),
        (
            "an extension header of one octet",
            hello()
                .extension(60, &[])
                .with(|f| f.packet.clear())
                .octets(),
            D::ExtensionCut,
        ),
        (
            "hop-by-hop options in second place",
            hello()
                .extension(60, &PADDING)
                .extension(0, &PADDING)
                .octets(),
            D::HopByHopPlace,
        ),
        (
            "two hop-by-hop headers",
            hello()
                .extension(0, &PADDING)
                .extension(0, &PADDING)
                .octets(),
            D::HopByHopPlace,
        ),
        (
            "an option past its header's end",
            hello().extension(0, &[0, 1, 5, 0, 0, 0, 0]).octets(),
            D::OptionLength,
        ),
        (
            "an option with no length",
            hello().extension(0, &[0, 1, 3, 0, 0, 0, 1]).octets(),
            D::OptionLength,
        ),
        (
            "a router alert of 4 octets",
            hello().extension(0, &[0, 5, 4, 0, 0, 0, 0]).octets(),
            D::OptionLength,
        ),
        (
            "an unknown option that drops",
            hello().extension(0, &[0, 0x7e, 4, 0, 0, 0, 0]).octets(),
            D::OptionUnknown,
        ),
        (
            "a jumbogram's option",
            hello().extension(0, &[0, 0xc2, 4, 0, 1, 0, 0]).octets(),
            D::OptionUnknown,
        ),
        (
            "a first fragment",
            hello().extension(44, &[0, 0, 1, 0, 0, 0, 9]).octets(),
            D::Fragment,
        ),
        (
            "a fragment that is whole",
            hello().extension(44, &[0, 0, 0, 0, 0, 0, 9]).octets(),
            D::Fragment,
        ),
        (
            "a fragment after options",
            hello()
                .extension(60, &PADDING)
                .extension(44, &[0, 0, 8, 0, 0, 0, 9])
                .octets(),
            D::Fragment,
        ),
        (
            "a routing header",
            hello().extension(43, &[0, 0, 0, 0, 0, 0, 0]).octets(),
            D::Routing,
        ),
        ("TCP", hello().with(|f| f.upper = 6).octets(), D::NextHeader),
        (
            "no next header",
            hello().with(|f| f.upper = 59).octets(),
            D::NextHeader,
        ),
        (
            "an authentication header",
            hello().extension(51, &[4, 0, 0, 0, 0, 0, 0]).octets(),
            D::NextHeader,
        ),
        // Checksums and lengths.
        (
            "three octets of ICMPv6",
            to_ours(vec![135, 0, 0]).octets(),
            D::IcmpShort,
        ),
        (
            "a wrong ICMPv6 checksum",
            solicitation_frame()
                .with(|f| {
                    f.sum = false;
                    f.packet[2] = 0x5a;
                })
                .octets(),
            D::IcmpChecksum,
        ),
        (
            "seven octets of UDP",
            hello().with(|f| f.packet.truncate(7)).octets(),
            D::UdpLength,
        ),
        (
            "a UDP length of 0",
            hello().with(|f| f.packet[5] = 0).octets(),
            D::UdpLength,
        ),
        (
            "a UDP length of 7",
            hello().with(|f| f.packet[5] = 7).octets(),
            D::UdpLength,
        ),
        (
            "a UDP length past the packet",
            hello().with(|f| f.packet[5] += 1).octets(),
            D::UdpLength,
        ),
        (
            "no UDP checksum",
            hello().with(|f| f.sum = false).octets(),
            D::UdpNoChecksum,
        ),
        (
            "a wrong UDP checksum",
            hello()
                .with(|f| {
                    f.sum = false;
                    f.packet[6] = 0x5a;
                })
                .octets(),
            D::UdpChecksum,
        ),
        // The source, and what it may send.
        (
            "a datagram from ourselves",
            hello().from(GLOBAL).octets(),
            D::OwnSource,
        ),
        (
            "a datagram from our tentative address",
            hello().from(TENTATIVE).octets(),
            D::OwnSource,
        ),
        (
            "a solicitation from ourselves",
            solicitation_frame().from(OURS).octets(),
            D::OwnSource,
        ),
        (
            "a datagram from ::",
            hello().from(Ipv6Addr::UNSPECIFIED).octets(),
            D::SourceUnspecified,
        ),
        (
            "an echo request from ::",
            echo_frame(b"x").from(Ipv6Addr::UNSPECIFIED).octets(),
            D::SourceUnspecified,
        ),
        (
            "a datagram to every node",
            Frame::new(NODES, 64, 17, udp(4000, 51515, b"hello")).octets(),
            D::UdpGroup,
        ),
        // Other ICMPv6 messages.
        (
            "a forged Packet Too Big",
            to_ours(icmp(2, 0, &[0, 0, 5, 0, 0x60, 0, 0, 0])).octets(),
            D::IcmpError,
        ),
        (
            "a forged unreachable",
            to_ours(icmp(1, 0, &[0; 8])).octets(),
            D::IcmpError,
        ),
        (
            "a redirect",
            to_ours(icmp(137, 0, &[0; 36])).octets(),
            D::Redirect,
        ),
        (
            "a router solicitation",
            to_ours(icmp(133, 0, &[0; 4])).octets(),
            D::RouterSolicitation,
        ),
        (
            "an echo reply",
            to_ours(icmp(129, 0, &[0; 4])).octets(),
            D::IcmpType,
        ),
        (
            "a listener's report",
            Frame::new(NODES, 1, 58, icmp(143, 0, &[0; 4]))
                .extension(0, &ALERT)
                .octets(),
            D::IcmpType,
        ),
        (
            "an echo request of code 1",
            to_ours(icmp(128, 1, &[0; 4])).octets(),
            D::IcmpCode,
        ),
        (
            "a solicitation of code 1",
            solicitation_frame().with(|f| f.packet[1] = 1).octets(),
            D::IcmpCode,
        ),
        (
            "an echo request without a number",
            to_ours(icmp(128, 0, &[0; 3])).octets(),
            D::EchoLength,
        ),
        // Neighbor discovery.
        (
            "a solicitation from another network",
            solicitation_frame().hops(254).octets(),
            D::NdHopLimit,
        ),
        (
            "an announcement from another network",
            announcement_frame(&announced()).hops(254).octets(),
            D::NdHopLimit,
        ),
        (
            "a solicitation of 23 octets",
            short_nd(135, 23).octets(),
            D::NdLength,
        ),
        (
            "an advertisement of 23 octets",
            short_nd(136, 23).octets(),
            D::NdLength,
        ),
        (
            "an announcement of 15 octets",
            short_nd(134, 15).octets(),
            D::NdLength,
        ),
        (
            "an announcement from a global address",
            announcement_frame(&announced()).from(FAR).octets(),
            D::NdSource,
        ),
        (
            "a solicitation for a group",
            to_ours(neighbor(135, 0, NODES, &link())).octets(),
            D::NdTarget,
        ),
        (
            "an advertisement for a group",
            to_ours(neighbor(136, 0, NODES, &[])).octets(),
            D::NdTarget,
        ),
        (
            "a probe to one node",
            solicitation(&[]).from(Ipv6Addr::UNSPECIFIED).octets(),
            D::ProbeDestination,
        ),
        (
            "a probe to every node",
            Frame::new(NODES, 255, 58, neighbor(135, 0, OURS, &[]))
                .from(Ipv6Addr::UNSPECIFIED)
                .octets(),
            D::ProbeDestination,
        ),
        (
            "a probe with a hardware address",
            solicitation_frame().from(Ipv6Addr::UNSPECIFIED).octets(),
            D::ProbeLinkAddress,
        ),
        (
            "an advertisement to a group that was asked for",
            claim_frame(GLOBAL).with(|f| f.packet[4] = 0x60).octets(),
            D::Solicited,
        ),
        (
            "an option of length 0",
            solicitation(&[1, 0, 2, 0, 0, 0, 0, 2]).octets(),
            D::NdOptionZero,
        ),
        (
            "a last option of length 0",
            solicitation(&[link(), vec![14, 0]].concat()).octets(),
            D::NdOptionZero,
        ),
        (
            "an option past the end",
            solicitation(&[1, 2, 2, 0, 0, 0, 0, 2]).octets(),
            D::NdOptionCut,
        ),
        (
            "one octet of an option",
            solicitation(&[link(), vec![1]].concat()).octets(),
            D::NdOptionCut,
        ),
        (
            "33 options",
            solicitation(&link().repeat(33)).octets(),
            D::NdOptionCount,
        ),
        (
            "100 options",
            solicitation(&link().repeat(100)).octets(),
            D::NdOptionCount,
        ),
        (
            "a hardware address that is a group's",
            solicitation(&group_link()).octets(),
            D::NdLinkAddress,
        ),
        (
            "a second hardware address that is a group's",
            solicitation(&[link(), group_link()].concat()).octets(),
            D::NdLinkAddress,
        ),
        // Queries.
        (
            "a query from another network",
            query_frame(general()).hops(2).octets(),
            D::QueryHopLimit,
        ),
        (
            "a query from a global address",
            query_frame(general()).from(FAR).octets(),
            D::QuerySource,
        ),
        (
            "a query without a router alert",
            query_frame(general())
                .with(|f| f.extensions.clear())
                .octets(),
            D::QueryAlert,
        ),
        (
            "a query with another router alert",
            query_frame(general())
                .with(|f| f.extensions[0].1[4] = 1)
                .octets(),
            D::QueryAlert,
        ),
        (
            "a query with its router alert in the wrong header",
            query_frame(general())
                .with(|f| f.extensions[0].0 = 60)
                .octets(),
            D::QueryAlert,
        ),
        (
            "a query of 23 octets",
            query_frame(general())
                .with(|f| f.packet.truncate(23))
                .octets(),
            D::QueryLength,
        ),
        (
            "a query of 26 octets",
            query_frame(general())
                .with(|f| f.packet.truncate(26))
                .octets(),
            D::QueryLength,
        ),
        (
            "a query with fewer sources than it says",
            query_frame(query(1000, group_of(OURS), &[FAR]))
                .with(|f| f.packet[27] = 2)
                .octets(),
            D::QueryLength,
        ),
        (
            "a query for one node",
            query_frame(query(1000, OURS, &[])).octets(),
            D::QueryGroup,
        ),
    ]
}

/// Makes the checksum of a frame right, if it is IPv6 and holds ICMPv6 or
/// UDP after headers that can be walked over. A fuzzer can't find a
/// checksum by itself.
pub fn repair(frame: &mut [u8]) {
    let Some(packet) = frame.get_mut(14..) else {
        return;
    };
    if packet.len() < 40 {
        return;
    }
    let address = |at: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&packet[at..at + 16]).unwrap());
    let (source, destination) = (address(8), address(24));
    let end = packet
        .len()
        .min(40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])));
    let (mut next, mut at) = (packet[6], 40);
    while next == 0 || next == 60 {
        if at + 2 > end {
            return;
        }
        next = packet[at];
        at += 8 * (1 + usize::from(packet[at + 1]));
    }
    let Some(upper) = packet.get_mut(at..end) else {
        return;
    };
    let (place, length) = match next {
        17 if upper.len() >= 8 => (
            6,
            usize::from(u16::from_be_bytes([upper[4], upper[5]])).min(upper.len()),
        ),
        58 if upper.len() >= 4 => (2, upper.len()),
        #[cfg(feature = "time-flows")]
        6 if upper.len() >= 20 => (16, upper.len()),
        _ => return,
    };
    upper[place..place + 2].fill(0);
    let sum = match checksum(source, destination, next, &upper[..length]) {
        0 if next == 17 => 0xffff,
        sum => sum,
    };
    upper[place..place + 2].copy_from_slice(&sum.to_be_bytes());
}
