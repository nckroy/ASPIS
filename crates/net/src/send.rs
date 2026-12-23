// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The frames that a node sends: solicitations and advertisements for
//! neighbors, solicitations for routers, multicast reports, echo replies,
//! UDP datagrams, and TCP segments whose headers a client wrote. Nothing
//! else, and no ICMPv6 errors.
//!
//! [`write()`] sets what the RFCs fix: hop limit 255 for neighbor
//! discovery, and hop limit 1 and the router alert for a report. Whom a
//! frame is for, and when it may be sent, is the caller's to know.

use core::net::Ipv6Addr;

use crate::{
    Mac,
    checksum::{self, ICMPV6, TCP, UDP},
    nd::{NONCE, SOURCE_LINK, TARGET_LINK},
    octets::Writer,
    receive::{
        ADVERTISEMENT, ECHO_REPLY, ETHER, ETHER_IPV6, HOP_BY_HOP, IPV6, PADN, REPORT, ROUTER_ALERT,
        ROUTER_SOLICITATION, SOLICITATION, TCP_HEADER,
    },
};

/// The octets before a datagram's data: the Ethernet, IPv6 and UDP headers.
pub const DATAGRAM_HEADERS: usize = ETHER + IPV6 + 8;

/// Where a frame is from and where it goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Path {
    /// Our card.
    pub from: Mac,
    /// The next card, or a group's address.
    pub to: Mac,
    /// Our address, or `::`.
    pub source: Ipv6Addr,
    /// The packet's end.
    pub destination: Ipv6Addr,
}

/// A record of a multicast report (RFC 9777, section 5.2.13), for a group
/// of which we want every source.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Record {
    /// What it says.
    pub kind: RecordKind,
    /// The group.
    pub group: Ipv6Addr,
}

/// What a record of a multicast report says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecordKind {
    /// We listen to it: the answer to a query. MODE_IS_EXCLUDE, with no
    /// sources.
    Listening = 2,
    /// We listen to it no longer. CHANGE_TO_INCLUDE_MODE, with no sources.
    Left = 3,
    /// We listen to it from now on. CHANGE_TO_EXCLUDE_MODE, with no
    /// sources.
    Joined = 4,
}

/// What a frame is to hold.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outgoing<'a> {
    /// RFC 4861, section 4.3.
    Solicitation {
        /// The address that it is about.
        target: Ipv6Addr,
        /// Our card, or None in a probe from `::`.
        link: Option<Mac>,
        /// The nonce of a probe (RFC 7527).
        nonce: Option<[u8; 6]>,
    },
    /// RFC 4861, section 4.4. We are no router, so its R flag is 0.
    Advertisement {
        /// The address that it is about, which is ours.
        target: Ipv6Addr,
        /// A solicitation asked for it, and it goes to that one node.
        solicited: bool,
        /// It replaces a hardware address that is already known.
        replaces: bool,
        /// Our card.
        link: Mac,
    },
    /// RFC 4861, section 4.1.
    RouterSolicitation {
        /// Our card, or None from `::`.
        link: Option<Mac>,
    },
    /// RFC 9777, section 5.2.
    Report {
        /// The groups.
        records: &'a [Record],
    },
    /// RFC 4443, section 4.2.
    EchoReply {
        /// The request's identifier and sequence number.
        id: [u8; 4],
        /// The request's data.
        data: &'a [u8],
        /// How many routers it may cross.
        hop_limit: u8,
    },
    /// RFC 768.
    Datagram {
        /// Our port.
        source_port: u16,
        /// The other end's port.
        destination_port: u16,
        /// The two bits of explicit congestion notification. Higher bits
        /// are ignored.
        ecn: u8,
        /// What it carries.
        data: &'a [u8],
        /// How many routers it may cross.
        hop_limit: u8,
    },
    /// RFC 9293. **Its ports and its checksum are written here,** whatever the
    /// client's header has in their places. So it can't speak for another
    /// flow. The rest of the header is the client's own affair.
    Segment {
        /// Our port.
        source_port: u16,
        /// The other end's port.
        destination_port: u16,
        /// The two bits of explicit congestion notification. Higher bits
        /// are ignored.
        ecn: u8,
        /// Its header of at least 20 octets, and what it carries. A shorter
        /// one isn't written.
        octets: &'a [u8],
        /// How many routers it may cross.
        hop_limit: u8,
    },
}

impl Writer<'_> {
    /// A hardware address, as an option.
    fn link(&mut self, kind: u8, link: Mac) -> Option<()> {
        self.put(&[kind, 1])?;
        self.put(&link.0)
    }
}

/// Writes a frame at the start of `out`, and gives its length. None if it
/// doesn't fit there or in an IPv6 packet: `out` then holds nothing of use.
pub fn write(out: &mut [u8], path: &Path, message: &Outgoing<'_>) -> Option<usize> {
    let (headers, rest) = out.split_at_mut_checked(ETHER + IPV6)?;
    let room = rest.len();
    let mut w = Writer { rest };
    // A report has the router alert before it: ICMPv6 follows, no more
    // units, the alert of 2 octets, whose value is 0, and 2 of padding.
    let before = if let Outgoing::Report { .. } = message {
        w.put(&[ICMPV6, 0, ROUTER_ALERT, 2, 0, 0, PADN, 0])?;
        8
    } else {
        0
    };
    let (hop_limit, ecn) = body(&mut w, message)?;
    let length = room - w.rest.len();
    let packet = rest.get_mut(before..length)?;

    let upper = match message {
        Outgoing::Datagram { .. } => {
            let length = u16::try_from(packet.len()).ok()?;
            packet.get_mut(4..6)?.copy_from_slice(&length.to_be_bytes());
            UDP
        }
        Outgoing::Segment { .. } => TCP,
        _ => ICMPV6,
    };
    let sum = checksum::upper_layer(&path.source, &path.destination, upper, packet, &[]);
    let (place, sum) = match upper {
        // Zero would say that there is no checksum (RFC 8200, section 8.1).
        UDP => (6..8, if sum == 0 { 0xffff } else { sum }),
        TCP => (16..18, sum),
        _ => (2..4, sum),
    };
    packet.get_mut(place)?.copy_from_slice(&sum.to_be_bytes());

    let mut w = Writer { rest: headers };
    w.put(&path.to.0)?;
    w.put(&path.from.0)?;
    w.put(&ETHER_IPV6.to_be_bytes())?;
    // The version, the traffic class, of which only ECN's bits are set, and
    // a flow label of 0.
    w.put(&[0x60, (ecn & 3) << 4, 0, 0])?;
    w.put(&u16::try_from(length).ok()?.to_be_bytes())?;
    let next = if before == 0 { upper } else { HOP_BY_HOP };
    w.put(&[next, hop_limit])?;
    w.put(&path.source.octets())?;
    w.put(&path.destination.octets())?;
    Some(ETHER + IPV6 + length)
}

/// Writes the upper layer's packet, with a checksum of 0 and, for UDP, a
/// length of 0. Gives the hop limit and ECN's bits.
fn body(w: &mut Writer<'_>, message: &Outgoing<'_>) -> Option<(u8, u8)> {
    Some(match *message {
        Outgoing::Solicitation {
            target,
            link,
            nonce,
        } => {
            w.put(&[SOLICITATION, 0, 0, 0, 0, 0, 0, 0])?;
            w.put(&target.octets())?;
            if let Some(link) = link {
                w.link(SOURCE_LINK, link)?;
            }
            if let Some(nonce) = nonce {
                w.put(&[NONCE, 1])?;
                w.put(&nonce)?;
            }
            (255, 0)
        }
        Outgoing::Advertisement {
            target,
            solicited,
            replaces,
            link,
        } => {
            let flags = u8::from(solicited) << 6 | u8::from(replaces) << 5;
            w.put(&[ADVERTISEMENT, 0, 0, 0, flags, 0, 0, 0])?;
            w.put(&target.octets())?;
            w.link(TARGET_LINK, link)?;
            (255, 0)
        }
        Outgoing::RouterSolicitation { link } => {
            w.put(&[ROUTER_SOLICITATION, 0, 0, 0, 0, 0, 0, 0])?;
            if let Some(link) = link {
                w.link(SOURCE_LINK, link)?;
            }
            (255, 0)
        }
        Outgoing::Report { records } => {
            w.put(&[REPORT, 0, 0, 0, 0, 0])?;
            w.put(&u16::try_from(records.len()).ok()?.to_be_bytes())?;
            for record in records {
                // No auxiliary data and no sources.
                w.put(&[record.kind as u8, 0, 0, 0])?;
                w.put(&record.group.octets())?;
            }
            (1, 0)
        }
        Outgoing::EchoReply {
            id,
            data,
            hop_limit,
        } => {
            w.put(&[ECHO_REPLY, 0, 0, 0])?;
            w.put(&id)?;
            w.put(data)?;
            (hop_limit, 0)
        }
        Outgoing::Datagram {
            source_port,
            destination_port,
            ecn,
            data,
            hop_limit,
        } => {
            w.put(&source_port.to_be_bytes())?;
            w.put(&destination_port.to_be_bytes())?;
            w.put(&[0; 4])?;
            w.put(data)?;
            (hop_limit, ecn)
        }
        Outgoing::Segment {
            source_port,
            destination_port,
            ecn,
            octets,
            hop_limit,
        } => {
            let (header, data) = octets.split_first_chunk::<TCP_HEADER>()?;
            let [_, _, _, _, between @ .., _, _, urgent_1, urgent_2] = header;
            w.put(&source_port.to_be_bytes())?;
            w.put(&destination_port.to_be_bytes())?;
            w.put(between)?;
            w.put(&[0, 0, *urgent_1, *urgent_2])?;
            w.put(data)?;
            (hop_limit, ecn)
        }
    })
}
