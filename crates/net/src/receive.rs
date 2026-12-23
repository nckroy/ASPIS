// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One frame from the wire.
//!
//! The checks run in the order of [`Dropped`], from the outside in, and
//! nothing is kept or answered on the way:
//!
//! 1. Ethernet: the length, the addresses and the type;
//! 2. IPv6: the version, the length, the source and the destination;
//! 3. extension headers: hop-by-hop and destination options are walked
//!    over, within bounds, and any other header drops the packet;
//! 4. the checksum of ICMPv6, UDP or TCP. **TCP comes in only where a build
//!    has a flow for it** (feature `time-flows`), and nobody answers a segment
//!    that no flow wants;
//! 5. a source that is our own. **A neighbor advertisement is exempt.**
//!    The owner of an address sends it from that address, so when two nodes
//!    have one address its source is always "ours", and it is how we hear
//!    of the other node;
//! 6. each message's own rules.
//!
//! RFC 6085 lets a packet for a group come in a frame for one card, so
//! nothing compares the two destinations.

use core::net::Ipv6Addr;

#[cfg(feature = "time-flows")]
use crate::checksum::TCP;
use crate::{
    Dropped, Mac,
    addr::{ALL_NODES, is_solicited_node, solicited_node},
    checksum::{self, ICMPV6, UDP},
    nd::{NdOption, Options},
    octets::{array, ip_at, u8_at, u16_at, u32_at},
};

/// Most extension headers in one packet.
pub const EXTENSIONS_MAX: usize = 4;
/// Most octets that a packet's extension headers have together.
pub const EXTENSION_OCTETS_MAX: usize = 256;

/// The length of an Ethernet header.
pub(crate) const ETHER: usize = 14;
/// The length of an IPv6 header.
pub(crate) const IPV6: usize = 40;
/// The type of a frame that holds IPv6 (RFC 2464, section 3).
pub(crate) const ETHER_IPV6: u16 = 0x86dd;
/// The length of a TCP header without options.
pub(crate) const TCP_HEADER: usize = 20;
pub(crate) const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const DESTINATION_OPTIONS: u8 = 60;
/// The options of RFC 8200, section 4.2, and RFC 2711.
const PAD1: u8 = 0;
pub(crate) const PADN: u8 = 1;
pub(crate) const ROUTER_ALERT: u8 = 5;
/// The router alert of a multicast listener message.
const ALERT_MULTICAST: u16 = 0;

pub(crate) const ECHO_REQUEST: u8 = 128;
pub(crate) const ECHO_REPLY: u8 = 129;
const QUERY: u8 = 130;
pub(crate) const ROUTER_SOLICITATION: u8 = 133;
const ROUTER_ADVERTISEMENT: u8 = 134;
pub(crate) const SOLICITATION: u8 = 135;
pub(crate) const ADVERTISEMENT: u8 = 136;
const REDIRECT: u8 = 137;
pub(crate) const REPORT: u8 = 143;

/// One of our addresses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Address {
    /// The address.
    pub ip: Ipv6Addr,
    /// It is still being checked for duplicates. Until that ends, nothing
    /// is taken for the address, but its solicited-node group is joined and
    /// a packet from it is "ours".
    pub tentative: bool,
}

/// What a frame is checked against.
#[derive(Clone, Copy, Debug)]
pub struct Local<'a> {
    /// The card's address.
    pub mac: Mac,
    /// The longest frame of the link, header included.
    pub max_frame: usize,
    /// Our addresses. The groups that we listen to are all nodes and the
    /// solicited-node group of each of them.
    pub addresses: &'a [Address],
}

impl Local<'_> {
    /// Whether `ip` is an address that we use.
    fn is_assigned(&self, ip: &Ipv6Addr) -> bool {
        self.addresses.iter().any(|a| !a.tentative && a.ip == *ip)
    }

    /// Whether `ip` is ours, or may soon be.
    fn is_own(&self, ip: &Ipv6Addr) -> bool {
        self.addresses.iter().any(|a| a.ip == *ip)
    }

    /// Whether we listen to a group for which `matches` holds.
    fn listens(&self, matches: impl Fn(&Ipv6Addr) -> bool) -> bool {
        matches(&ALL_NODES)
            || self
                .addresses
                .iter()
                .any(|a| matches(&solicited_node(&a.ip)))
    }
}

/// A frame that passed every check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Received<'a> {
    /// The card that sent it.
    pub mac: Mac,
    /// Where it is from: a node's address, or `::` for a probe.
    pub source: Ipv6Addr,
    /// One of our assigned addresses, or a group that we joined.
    pub destination: Ipv6Addr,
    /// What is in it.
    pub message: Message<'a>,
}

/// What a frame holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Message<'a> {
    /// A neighbor solicitation: someone looks for an address, or checks it
    /// for duplicates when its source is `::`.
    Solicitation(Solicitation<'a>),
    /// A neighbor advertisement: someone says that it has an address.
    Advertisement(Advertisement),
    /// A router's announcement.
    Router(RouterAdvertisement<'a>),
    /// A router asks which groups we listen to.
    Query(Query),
    /// An echo request.
    Echo(Echo<'a>),
    /// A UDP datagram, to one of our addresses.
    Datagram(Datagram<'a>),
    /// A TCP segment, to one of our addresses. Only a build with the feature
    /// `time-flows` has one.
    Segment(Segment<'a>),
}

/// RFC 4861, section 4.3.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Solicitation<'a> {
    /// The address that it is about. No group.
    pub target: Ipv6Addr,
    /// The sender's hardware address, from the first option that has one.
    /// None in a probe.
    pub link: Option<Mac>,
    /// The nonce (RFC 7527), from the first option that has one: at least 6
    /// octets.
    pub nonce: Option<&'a [u8]>,
}

/// RFC 4861, section 4.4.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Advertisement {
    /// The address that it is about. No group.
    pub target: Ipv6Addr,
    /// The R flag: the sender is a router.
    pub router: bool,
    /// The S flag: a solicitation asked for it.
    pub solicited: bool,
    /// The O flag: it replaces a hardware address that is already known.
    pub replaces: bool,
    /// The target's hardware address, from the first option that has one.
    pub link: Option<Mac>,
}

/// RFC 4861, section 4.2. Its values are as the router sent them, and are
/// not yet held to any bound.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RouterAdvertisement<'a> {
    /// The hop limit that packets should start with. Zero says nothing.
    pub hop_limit: u8,
    /// The M flag: addresses come from DHCPv6.
    pub managed: bool,
    /// The O flag: other settings come from DHCPv6.
    pub other: bool,
    /// How long it is a default router, in seconds. Zero means that it
    /// isn't one.
    pub lifetime: u16,
    /// How long a neighbor stays reachable, in milliseconds. Zero says
    /// nothing.
    pub reachable: u32,
    /// The time between solicitations, in milliseconds. Zero says nothing.
    pub retransmit: u32,
    /// The router's hardware address, from the first option that has one.
    pub link: Option<Mac>,
    /// All options. [`Options::malformed`] counts those that were skipped.
    pub options: Options<'a>,
}

/// A multicast listener query (RFC 9777, section 5.1). Its sources aren't
/// kept: we listen to every source of a group, so a query about some of
/// them is a query about the group.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Query {
    /// The group that it is about, or None for all.
    pub group: Option<Ipv6Addr>,
    /// How long an answer may take, in milliseconds.
    pub max_delay: u32,
    /// It is of MLD version 1 (RFC 9777, section 8.1).
    pub version_1: bool,
}

/// RFC 4443, section 4.1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Echo<'a> {
    /// The identifier and the sequence number, which the answer repeats.
    pub id: [u8; 4],
    /// The rest, which the answer repeats too.
    pub data: &'a [u8],
}

/// A UDP datagram (RFC 768).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Datagram<'a> {
    /// The sender's port. Zero is possible.
    pub source_port: u16,
    /// Our port.
    pub destination_port: u16,
    /// The two bits of explicit congestion notification (RFC 3168).
    pub ecn: u8,
    /// What it carries.
    pub data: &'a [u8],
}

/// A TCP segment (RFC 9293). Only its length, its checksum and its ports were
/// looked at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Segment<'a> {
    /// The sender's port. Zero is possible.
    pub source_port: u16,
    /// Our port.
    pub destination_port: u16,
    /// The two bits of explicit congestion notification (RFC 3168).
    pub ecn: u8,
    /// All of it: its header, of at least 20 octets, and what it carries.
    pub octets: &'a [u8],
}

/// An IPv6 packet's addresses and the fields that a message's rules read.
struct Header {
    source: Ipv6Addr,
    destination: Ipv6Addr,
    hop_limit: u8,
    traffic_class: u8,
    /// The value of the router alert among the hop-by-hop options.
    alert: Option<u16>,
}

fn need(right: bool, or: Dropped) -> Result<(), Dropped> {
    if right { Ok(()) } else { Err(or) }
}

/// Checks a frame, and reads what it holds.
pub fn receive<'a>(frame: &'a [u8], local: &Local<'_>) -> Result<Received<'a>, Dropped> {
    // Ethernet.
    let (to, from, kind) = (array(frame, 0), array(frame, 6), u16_at(frame, 12));
    let (Some(to), Some(mac), Some(kind)) = (to.map(Mac), from.map(Mac), kind) else {
        return Err(Dropped::FrameShort);
    };
    need(frame.len() <= local.max_frame, Dropped::FrameLong)?;
    need(
        to == local.mac || local.listens(|g| Mac::of_group(g) == to),
        Dropped::EtherDestination,
    )?;
    need(mac.is_card(), Dropped::EtherSource)?;
    need(kind == ETHER_IPV6, Dropped::EtherType)?;
    let packet = frame.get(ETHER..).unwrap_or_default();

    // IPv6. A frame may be longer than its packet: the rest is padding.
    let (Some(first), Some(length), Some(next), Some(hop_limit), Some(source), Some(destination)) = (
        u16_at(packet, 0),
        u16_at(packet, 4),
        u8_at(packet, 6),
        u8_at(packet, 7),
        ip_at(packet, 8),
        ip_at(packet, 24),
    ) else {
        return Err(Dropped::Ipv6Short);
    };
    need(first >> 12 == 6, Dropped::Version)?;
    let payload = packet
        .get(IPV6..IPV6 + usize::from(length))
        .ok_or(Dropped::PayloadLength)?;
    need(!source.is_multicast(), Dropped::SourceGroup)?;
    need(!source.is_loopback(), Dropped::SourceLoopback)?;
    need(source.to_ipv4_mapped().is_none(), Dropped::SourceMapped)?;
    need(!destination.is_loopback(), Dropped::DestinationLoopback)?;
    need(
        local.is_assigned(&destination) || local.listens(|g| *g == destination),
        Dropped::Destination,
    )?;

    let (next, upper, alert) = extensions(next, payload)?;
    let header = Header {
        source,
        destination,
        hop_limit,
        // The octet between the version and the flow label.
        traffic_class: (first >> 4) as u8,
        alert,
    };
    let own = local.is_own(&source);
    let message = match next {
        UDP => udp(&header, upper, own)?,
        #[cfg(feature = "time-flows")]
        TCP => tcp(&header, upper, own)?,
        _ => icmp(&header, upper, own)?,
    };
    Ok(Received {
        mac,
        source,
        destination,
        message,
    })
}

/// Walks over the extension headers, and gives the number of the upper
/// layer, ICMPv6, UDP or TCP, its packet, and the hop-by-hop options' router
/// alert.
fn extensions(first: u8, payload: &[u8]) -> Result<(u8, &[u8], Option<u16>), Dropped> {
    let (mut next, mut rest, mut alert) = (first, payload, None);
    // One more turn than headers: the last finds the upper layer.
    for turn in 0..=EXTENSIONS_MAX {
        match next {
            ICMPV6 | UDP => return Ok((next, rest, alert)),
            #[cfg(feature = "time-flows")]
            TCP => return Ok((next, rest, alert)),
            HOP_BY_HOP if turn > 0 => return Err(Dropped::HopByHopPlace),
            HOP_BY_HOP | DESTINATION_OPTIONS => {}
            FRAGMENT => return Err(Dropped::Fragment),
            ROUTING => return Err(Dropped::Routing),
            _ => return Err(Dropped::NextHeader),
        }
        need(turn < EXTENSIONS_MAX, Dropped::ExtensionCount)?;
        let units = u8_at(rest, 1).ok_or(Dropped::ExtensionCut)?;
        let length = 8 * (usize::from(units) + 1);
        let before = payload.len() - rest.len();
        need(
            before + length <= EXTENSION_OCTETS_MAX,
            Dropped::ExtensionOctets,
        )?;
        let (header, after) = rest.split_at_checked(length).ok_or(Dropped::ExtensionCut)?;
        let found = options(header.get(2..).unwrap_or_default())?;
        if next == HOP_BY_HOP {
            alert = found;
        }
        next = u8_at(header, 0).ok_or(Dropped::ExtensionCut)?;
        rest = after;
    }
    Err(Dropped::ExtensionCount)
}

/// Walks over one header's options (RFC 8200, section 4.2), and gives the
/// value of the first router alert.
fn options(octets: &[u8]) -> Result<Option<u16>, Dropped> {
    let (mut rest, mut alert) = (octets, None);
    while let Some((&kind, after)) = rest.split_first() {
        if kind == PAD1 {
            rest = after;
            continue;
        }
        let (&length, after) = after.split_first().ok_or(Dropped::OptionLength)?;
        let (value, after) = after
            .split_at_checked(usize::from(length))
            .ok_or(Dropped::OptionLength)?;
        match kind {
            PADN => {}
            ROUTER_ALERT => {
                let value = value.try_into().map_err(|_| Dropped::OptionLength)?;
                alert = alert.or(Some(u16::from_be_bytes(value)));
            }
            // The first two bits say what to do with an unknown option:
            // skip it if they are 0.
            _ => need(kind >> 6 == 0, Dropped::OptionUnknown)?,
        }
        rest = after;
    }
    Ok(alert)
}

/// A UDP packet. `own` says that its source is ours.
fn udp<'a>(header: &Header, packet: &'a [u8], own: bool) -> Result<Message<'a>, Dropped> {
    // The length counts, and not the rest of the packet (RFC 8200, section
    // 8.1). Octets after it belong to nobody (RFC 9868).
    let length = u16_at(packet, 4).map(usize::from).unwrap_or(0);
    need(length >= 8, Dropped::UdpLength)?;
    let datagram = packet.get(..length).ok_or(Dropped::UdpLength)?;
    let (Some(source_port), Some(destination_port), Some(sum), Some(data)) = (
        u16_at(datagram, 0),
        u16_at(datagram, 2),
        u16_at(datagram, 6),
        datagram.get(8..),
    ) else {
        return Err(Dropped::UdpLength);
    };
    need(sum != 0, Dropped::UdpNoChecksum)?;
    let (source, destination) = (&header.source, &header.destination);
    need(
        checksum::upper_layer(source, destination, UDP, datagram, &[]) == 0,
        Dropped::UdpChecksum,
    )?;
    need(!own, Dropped::OwnSource)?;
    need(!source.is_unspecified(), Dropped::SourceUnspecified)?;
    need(!destination.is_multicast(), Dropped::UdpGroup)?;
    Ok(Message::Datagram(Datagram {
        source_port,
        destination_port,
        ecn: header.traffic_class & 3,
        data,
    }))
}

/// A TCP segment. `own` says that its source is ours. RFC 9293, section
/// 3.9.2.3 drops one for a group too.
#[cfg(feature = "time-flows")]
fn tcp<'a>(header: &Header, segment: &'a [u8], own: bool) -> Result<Message<'a>, Dropped> {
    let (Some(source_port), Some(destination_port)) = (u16_at(segment, 0), u16_at(segment, 2))
    else {
        return Err(Dropped::TcpLength);
    };
    need(segment.len() >= TCP_HEADER, Dropped::TcpLength)?;
    let (source, destination) = (&header.source, &header.destination);
    need(
        checksum::upper_layer(source, destination, TCP, segment, &[]) == 0,
        Dropped::TcpChecksum,
    )?;
    need(!own, Dropped::OwnSource)?;
    need(!source.is_unspecified(), Dropped::SourceUnspecified)?;
    need(!destination.is_multicast(), Dropped::TcpGroup)?;
    Ok(Message::Segment(Segment {
        source_port,
        destination_port,
        ecn: header.traffic_class & 3,
        octets: segment,
    }))
}

/// An ICMPv6 message. `own` says that its source is ours.
fn icmp<'a>(header: &Header, packet: &'a [u8], own: bool) -> Result<Message<'a>, Dropped> {
    let (Some(kind), Some(code), Some(body)) =
        (u8_at(packet, 0), u8_at(packet, 1), packet.get(4..))
    else {
        return Err(Dropped::IcmpShort);
    };
    let (source, destination) = (&header.source, &header.destination);
    need(
        checksum::upper_layer(source, destination, ICMPV6, packet, &[]) == 0,
        Dropped::IcmpChecksum,
    )?;
    need(!own || kind == ADVERTISEMENT, Dropped::OwnSource)?;
    need(
        !source.is_unspecified() || matches!(kind, SOLICITATION | ROUTER_SOLICITATION),
        Dropped::SourceUnspecified,
    )?;
    match kind {
        0..=127 => Err(Dropped::IcmpError),
        REDIRECT => Err(Dropped::Redirect),
        ROUTER_SOLICITATION => Err(Dropped::RouterSolicitation),
        // RFC 9777, section 5.1.1: a query's code is ignored.
        QUERY => query(header, body),
        ECHO_REQUEST => {
            need(code == 0, Dropped::IcmpCode)?;
            let (id, data) = body.split_first_chunk().ok_or(Dropped::EchoLength)?;
            Ok(Message::Echo(Echo { id: *id, data }))
        }
        SOLICITATION | ADVERTISEMENT | ROUTER_ADVERTISEMENT => {
            need(header.hop_limit == 255, Dropped::NdHopLimit)?;
            need(code == 0, Dropped::IcmpCode)?;
            match kind {
                SOLICITATION => solicitation(header, body),
                ADVERTISEMENT => advertisement(header, body),
                _ => router(header, body),
            }
        }
        _ => Err(Dropped::IcmpType),
    }
}

/// The flags or reserved octets, the target and the options, with which
/// both of a neighbor's messages start.
fn neighbor(body: &[u8]) -> Result<(u8, Ipv6Addr, Options<'_>), Dropped> {
    let (Some(flags), Some(target), Some(options)) =
        (u8_at(body, 0), ip_at(body, 4), body.get(20..))
    else {
        return Err(Dropped::NdLength);
    };
    need(!target.is_multicast(), Dropped::NdTarget)?;
    Ok((flags, target, Options::new(options)?))
}

/// The first hardware address that `pick` takes from an option. No address
/// that it takes may be one that no card has.
fn link(
    options: Options<'_>,
    pick: impl Fn(NdOption<'_>) -> Option<Mac>,
) -> Result<Option<Mac>, Dropped> {
    let mut first = None;
    for mac in options.filter_map(pick) {
        need(mac.is_card(), Dropped::NdLinkAddress)?;
        first = first.or(Some(mac));
    }
    Ok(first)
}

fn source_link(option: NdOption<'_>) -> Option<Mac> {
    match option {
        NdOption::SourceLink(mac) => Some(mac),
        _ => None,
    }
}

fn target_link(option: NdOption<'_>) -> Option<Mac> {
    match option {
        NdOption::TargetLink(mac) => Some(mac),
        _ => None,
    }
}

/// RFC 4861, section 7.1.1.
fn solicitation<'a>(header: &Header, body: &'a [u8]) -> Result<Message<'a>, Dropped> {
    let (_, target, mut options) = neighbor(body)?;
    let link = link(options, source_link)?;
    if header.source.is_unspecified() {
        need(
            is_solicited_node(&header.destination),
            Dropped::ProbeDestination,
        )?;
        need(link.is_none(), Dropped::ProbeLinkAddress)?;
    }
    let nonce = options.find_map(|o| match o {
        NdOption::Nonce(nonce) => Some(nonce),
        _ => None,
    });
    Ok(Message::Solicitation(Solicitation {
        target,
        link,
        nonce,
    }))
}

/// RFC 4861, section 7.1.2.
fn advertisement<'a>(header: &Header, body: &'a [u8]) -> Result<Message<'a>, Dropped> {
    let (flags, target, options) = neighbor(body)?;
    let solicited = flags & 0x40 != 0;
    need(
        !(solicited && header.destination.is_multicast()),
        Dropped::Solicited,
    )?;
    Ok(Message::Advertisement(Advertisement {
        target,
        router: flags & 0x80 != 0,
        solicited,
        replaces: flags & 0x20 != 0,
        link: link(options, target_link)?,
    }))
}

/// RFC 4861, section 6.1.2.
fn router<'a>(header: &Header, body: &'a [u8]) -> Result<Message<'a>, Dropped> {
    let (
        Some(hop_limit),
        Some(flags),
        Some(lifetime),
        Some(reachable),
        Some(retransmit),
        Some(options),
    ) = (
        u8_at(body, 0),
        u8_at(body, 1),
        u16_at(body, 2),
        u32_at(body, 4),
        u32_at(body, 8),
        body.get(12..),
    )
    else {
        return Err(Dropped::NdLength);
    };
    need(header.source.is_unicast_link_local(), Dropped::NdSource)?;
    let options = Options::new(options)?;
    Ok(Message::Router(RouterAdvertisement {
        hop_limit,
        managed: flags & 0x80 != 0,
        other: flags & 0x40 != 0,
        lifetime,
        reachable,
        retransmit,
        link: link(options, source_link)?,
        options,
    }))
}

/// RFC 9777, sections 5.1 and 8.1.
fn query<'a>(header: &Header, body: &'a [u8]) -> Result<Message<'a>, Dropped> {
    need(header.hop_limit == 1, Dropped::QueryHopLimit)?;
    need(header.source.is_unicast_link_local(), Dropped::QuerySource)?;
    need(header.alert == Some(ALERT_MULTICAST), Dropped::QueryAlert)?;
    let (Some(code), Some(group)) = (u16_at(body, 0), ip_at(body, 4)) else {
        return Err(Dropped::QueryLength);
    };
    let version_1 = body.len() == 20;
    if !version_1 {
        // A version 2 query has 4 octets more, then its sources. More
        // octets after those are ignored.
        let sources = u16_at(body, 22).ok_or(Dropped::QueryLength)?;
        need(
            body.len() >= 24 + 16 * usize::from(sources),
            Dropped::QueryLength,
        )?;
    }
    need(
        group.is_unspecified() || group.is_multicast(),
        Dropped::QueryGroup,
    )?;
    // Section 5.1.3: from 2^15 on, a code is a small floating-point number.
    // Version 1's field is the delay itself (section 8.2.1).
    let max_delay = if code < 0x8000 || version_1 {
        u32::from(code)
    } else {
        u32::from(code & 0x0fff | 0x1000) << (u32::from(code >> 12 & 7) + 3)
    };
    Ok(Message::Query(Query {
        group: (!group.is_unspecified()).then_some(group),
        max_delay,
        version_1,
    }))
}
