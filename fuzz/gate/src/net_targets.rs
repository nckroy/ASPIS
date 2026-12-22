// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C75's targets (ADR 0068, rules 4 and 5): `net-frame`, one frame from the
//! network, and [`net-stack`](stack), a node on a link.
//!
//! # `net-frame`
//!
//! The input is the frame's octets, as a card would give them. A fuzzer
//! can't find a checksum, so each input is read twice: as it is, and with
//! its checksum made right (`aspis_net::testing::repair`). The addresses
//! that it is checked against are the seeds' (`testing::LOCAL`).
//!
//! **The oracle is smoltcp's `wire` module**, a codec by other people.
//! Whatever `aspis-net` takes, smoltcp must take too, with the same fields.
//! The two differ in the ways that [`Difference`] lists, each with its
//! reason, and a seed shows each. What `aspis-net` drops isn't compared: it
//! drops much that is well formed, such as every ICMPv6 error.
//!
//! A message of a kind that `aspis-net` also sends is written again, and
//! must read back the same.

use std::net::Ipv6Addr;

use aspis_net::{
    Dropped, Mac, Message, Received,
    nd::{NdOption, Options},
    receive,
    send::{Outgoing, Path, write},
    testing::{self, LOCAL, OUR_MAC},
};
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        EthernetAddress, EthernetFrame, EthernetProtocol, Icmpv6Packet, Icmpv6Repr, IpProtocol,
        Ipv6ExtHeader, Ipv6OptionRepr, Ipv6OptionRouterAlert, Ipv6OptionsIterator, Ipv6Packet,
        Ipv6Repr, MldRepr, NdiscNeighborFlags, NdiscOption, NdiscOptionRepr, NdiscOptionType,
        NdiscPrefixInfoFlags, NdiscRepr, NdiscRouterFlags, UdpPacket, UdpRepr,
    },
};

use crate::KIB;

/// The longest input: an Ethernet frame of 1,514 octets, and 1 KiB more.
pub const FRAME_MAX: usize = 1514 + KIB;

kinds! {
    /// What an input can be besides dropped.
    const TAKEN = [];
    fn taken(message: &Message<'_>) {
        Message::Solicitation(_) => "solicitation",
        Message::Advertisement(_) => "advertisement",
        Message::Router(_) => "announcement",
        Message::Query(_) => "query",
        Message::Echo(_) => "echo",
        Message::Datagram(_) => "datagram",
    }
    fn difference(d: Difference) {
        Difference::PortZero => "differs-port-zero",
        Difference::QueryCode => "differs-query-code",
        Difference::QueryVersion1 => "differs-query-version-1",
        Difference::OptionLength => "differs-option-length",
        Difference::LinkLength => "differs-link-length",
        Difference::PrefixLength => "differs-prefix-length",
    }
}

/// Where smoltcp 0.14.0 differs from `aspis-net` on a frame that
/// `aspis-net` takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Difference {
    /// It refuses a datagram to port 0. `aspis-net`'s flows refuse it, since
    /// none has that port.
    PortZero,
    /// It refuses a query whose code isn't 0. RFC 9777, section 5.1.1 says
    /// to ignore the code.
    QueryCode,
    /// It refuses a query of MLD version 1, for its length.
    QueryVersion1,
    /// It refuses a whole message for a prefix option under 4 units, or a
    /// redirected header under 6. `aspis-net` skips the option.
    OptionLength,
    /// It takes the first 6 octets of a hardware address of 2 units or
    /// more. `aspis-net` skips the option.
    LinkLength,
    /// It takes a prefix of more than 128 bits. `aspis-net` skips the
    /// option.
    PrefixLength,
}

/// Every kind: what is taken, the differences, and each reason to drop.
pub const FRAME_KINDS: [&str; TAKEN.len() + Dropped::NAMES.len()] = {
    let mut all = [""; TAKEN.len() + Dropped::NAMES.len()];
    let mut i = 0;
    while i < all.len() {
        all[i] = if i < TAKEN.len() {
            TAKEN[i]
        } else {
            Dropped::NAMES[i - TAKEN.len()]
        };
        i += 1;
    }
    all
};

/// `net-frame`.
pub fn frame(input: &[u8]) {
    check(input);
    let mut repaired = input.to_vec();
    testing::repair(&mut repaired);
    if repaired != input {
        check(&repaired);
    }
}

/// `net-stack`: at most 200 frames, sends, jumps of the clock and changes of
/// the link. `aspis_net::testing` has the reader of inputs and the oracle,
/// which its seeded tests use too.
pub fn stack(input: &[u8]) {
    testing::script::run(input);
}

/// The kinds an input reaches in `net-frame`, as it is and with its
/// checksum made right.
pub fn frame_kinds(input: &[u8]) -> Vec<&'static str> {
    let mut repaired = input.to_vec();
    testing::repair(&mut repaired);
    [check(input), check(&repaired)].concat()
}

/// Reads a frame, and holds what is taken to the oracle and to the round
/// trip.
fn check(frame: &[u8]) -> Vec<&'static str> {
    let got = receive(frame, &LOCAL);
    // It keeps nothing.
    assert_eq!(got, receive(frame, &LOCAL));
    match got {
        Err(why) => vec![why.name()],
        Ok(got) => {
            again(&got);
            let mut kinds = vec![taken(&got.message)];
            kinds.extend(oracle(frame, &got).into_iter().map(difference));
            kinds
        }
    }
}

// ---- The round trip ----------------------------------------------------

/// Writes a message again, if it is one that a node sends, and reads it
/// back.
fn again(got: &Received<'_>) {
    let message = match got.message {
        Message::Solicitation(s) => {
            let nonce = match s.nonce.map(<[u8; 6]>::try_from) {
                Some(Err(_)) => return,
                nonce => nonce.map(Result::unwrap),
            };
            Outgoing::Solicitation {
                target: s.target,
                link: s.link,
                nonce,
            }
        }
        Message::Advertisement(a) => match a.link {
            Some(link) if !a.router => Outgoing::Advertisement {
                target: a.target,
                solicited: a.solicited,
                replaces: a.replaces,
                link,
            },
            _ => return,
        },
        Message::Datagram(d) => Outgoing::Datagram {
            source_port: d.source_port,
            destination_port: d.destination_port,
            ecn: d.ecn,
            data: d.data,
            hop_limit: 64,
        },
        Message::Router(_) | Message::Query(_) | Message::Echo(_) => return,
    };
    let path = Path {
        from: got.mac,
        to: if got.destination.is_multicast() {
            Mac::of_group(&got.destination)
        } else {
            OUR_MAC
        },
        source: got.source,
        destination: got.destination,
    };
    let mut out = [0; 1514];
    let length = write(&mut out, &path, &message).expect("no longer than what came");
    assert_eq!(receive(&out[..length], &LOCAL).as_ref(), Ok(got));
}

// ---- The oracle --------------------------------------------------------

/// Reads the frame with smoltcp, and compares. Gives the known differences
/// that it met, and panics on any other.
fn oracle(frame: &[u8], got: &Received<'_>) -> Vec<Difference> {
    let ether = EthernetFrame::new_checked(frame).expect("an Ethernet frame");
    assert_eq!(ether.src_addr(), EthernetAddress(got.mac.0));
    assert_eq!(ether.ethertype(), EthernetProtocol::Ipv6);
    let packet = Ipv6Packet::new_checked(ether.payload()).expect("an IPv6 packet");
    let ip = Ipv6Repr::parse(&packet).expect("an IPv6 header");
    assert_eq!((ip.src_addr, ip.dst_addr), (got.source, got.destination));

    // The extension headers.
    let (mut next, mut rest) = (packet.next_header(), packet.payload());
    let mut alert = false;
    while matches!(next, IpProtocol::HopByHop | IpProtocol::Ipv6Opts) {
        let header = Ipv6ExtHeader::new_checked(rest).expect("an extension header");
        for option in Ipv6OptionsIterator::new(header.payload()) {
            alert |= next == IpProtocol::HopByHop
                && matches!(
                    option.expect("an option"),
                    Ipv6OptionRepr::RouterAlert(Ipv6OptionRouterAlert::MulticastListenerDiscovery)
                );
        }
        next = header.next_header();
        rest = &rest[8 * (1 + usize::from(header.header_len()))..];
    }
    let checksums = ChecksumCapabilities::default();
    match next {
        IpProtocol::Udp => {
            let Message::Datagram(ours) = got.message else {
                panic!("smoltcp reads UDP: {got:?}")
            };
            let udp = UdpPacket::new_checked(rest).expect("a UDP packet");
            let (from, to) = (ip.src_addr.into(), ip.dst_addr.into());
            assert!(udp.verify_checksum(&from, &to));
            let read = UdpRepr::parse(&udp, &from, &to, &checksums);
            assert_eq!(read.is_err(), ours.destination_port == 0, "{got:?}");
            assert_eq!(
                (udp.src_port(), udp.dst_port()),
                (ours.source_port, ours.destination_port)
            );
            assert_eq!(udp.payload(), ours.data);
            assert_eq!(packet.traffic_class() & 3, ours.ecn);
            read.err()
                .map(|_| Difference::PortZero)
                .into_iter()
                .collect()
        }
        IpProtocol::Icmpv6 => {
            let icmp = Icmpv6Packet::new_checked(rest);
            if let Message::Query(query) = got.message {
                assert!(alert && packet.hop_limit() == 1, "{got:?}");
                if query.version_1 {
                    assert!(icmp.is_err() && rest.len() == 24, "{got:?}");
                    return vec![Difference::QueryVersion1];
                }
            }
            let icmp = icmp.expect("an ICMPv6 message");
            assert!(icmp.verify_checksum(&ip.src_addr, &ip.dst_addr));
            let read = Icmpv6Repr::parse(&ip.src_addr, &ip.dst_addr, &icmp, &checksums);
            messages(got, icmp.msg_code(), rest, read.ok())
        }
        other => panic!("smoltcp reads {other}: {got:?}"),
    }
}

/// Compares an ICMPv6 message, `packet`, with what smoltcp read, if it took
/// the message.
fn messages(
    got: &Received<'_>,
    code: u8,
    packet: &[u8],
    read: Option<Icmpv6Repr<'_>>,
) -> Vec<Difference> {
    match (got.message, read) {
        (Message::Query(_), None) => {
            assert_ne!(code, 0, "{got:?}");
            vec![Difference::QueryCode]
        }
        (
            Message::Query(ours),
            Some(Icmpv6Repr::Mld(MldRepr::Query {
                max_resp_code,
                mcast_addr,
                ..
            })),
        ) => {
            assert_eq!(ours.group.unwrap_or(Ipv6Addr::UNSPECIFIED), mcast_addr);
            // RFC 9777, section 5.1.3, in another form.
            let code = u32::from(max_resp_code);
            let delay = match code >> 15 {
                0 => code,
                _ => (0x1000 + code % 0x1000) * 2u32.pow(3 + code / 0x1000 % 8),
            };
            assert_eq!(ours.max_delay, delay);
            vec![]
        }
        (
            Message::Echo(ours),
            Some(Icmpv6Repr::EchoRequest {
                ident,
                seq_no,
                data,
            }),
        ) => {
            let id = [ident.to_be_bytes(), seq_no.to_be_bytes()].concat();
            assert_eq!((&ours.id[..], ours.data), (&id[..], data));
            vec![]
        }
        (Message::Solicitation(ours), read) => {
            let read = read.map(|r| match r {
                Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit { target_addr, .. }) => target_addr,
                other => panic!("smoltcp reads {other:?}: {got:?}"),
            });
            assert!(read.is_none_or(|target| target == ours.target));
            options(got, &packet[24..], read.is_some())
        }
        (Message::Advertisement(ours), read) => {
            let read = read.map(|r| match r {
                Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
                    flags, target_addr, ..
                }) => (flags, target_addr),
                other => panic!("smoltcp reads {other:?}: {got:?}"),
            });
            if let Some((flags, target)) = read {
                let has = |flag| flags.contains(flag);
                assert_eq!(target, ours.target);
                assert_eq!(has(NdiscNeighborFlags::ROUTER), ours.router);
                assert_eq!(has(NdiscNeighborFlags::SOLICITED), ours.solicited);
                assert_eq!(has(NdiscNeighborFlags::OVERRIDE), ours.replaces);
            }
            options(got, &packet[24..], read.is_some())
        }
        (Message::Router(ours), read) => {
            let took = read.is_some();
            match read {
                None => {}
                Some(Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
                    hop_limit,
                    flags,
                    router_lifetime,
                    reachable_time,
                    retrans_time,
                    ..
                })) => {
                    assert_eq!(hop_limit, ours.hop_limit);
                    assert_eq!(flags.contains(NdiscRouterFlags::MANAGED), ours.managed);
                    assert_eq!(flags.contains(NdiscRouterFlags::OTHER), ours.other);
                    assert_eq!(router_lifetime.secs(), u64::from(ours.lifetime));
                    assert_eq!(reachable_time.total_millis(), u64::from(ours.reachable));
                    assert_eq!(retrans_time.total_millis(), u64::from(ours.retransmit));
                }
                Some(other) => panic!("smoltcp reads {other:?}: {got:?}"),
            }
            options(got, &packet[16..], took)
        }
        (_, read) => panic!("smoltcp reads {read:?}: {got:?}"),
    }
}

/// Compares the options one by one. A message's own fields for them say
/// little: smoltcp keeps the last of each kind, and `aspis-net` the first.
/// `took` says whether smoltcp took the message.
fn options(got: &Received<'_>, octets: &[u8], took: bool) -> Vec<Difference> {
    let ours: Vec<_> = Options::new(octets)
        .expect("options that were taken")
        .collect();
    let (mut rest, mut met, mut fits) = (octets, Vec::new(), true);
    for option in &ours {
        let theirs = NdiscOption::new_unchecked(rest);
        let units = theirs.data_len();
        let read = NdiscOption::new_checked(rest)
            .ok()
            .map(|o| NdiscOptionRepr::parse(&o));
        fits &= read.is_some();
        let kind = u8::from(theirs.option_type());
        match (option, read) {
            (NdOption::SourceLink(mac), Some(Ok(NdiscOptionRepr::SourceLinkLayerAddr(a))))
            | (NdOption::TargetLink(mac), Some(Ok(NdiscOptionRepr::TargetLinkLayerAddr(a)))) => {
                assert_eq!(a.as_bytes(), mac.0);
            }
            (NdOption::Mtu(mtu), Some(Ok(NdiscOptionRepr::Mtu(theirs)))) => {
                assert_eq!(*mtu, theirs);
            }
            (NdOption::Prefix(p), Some(Ok(NdiscOptionRepr::PrefixInformation(theirs)))) => {
                let has = |flag| theirs.flags.contains(flag);
                assert_eq!(p.prefix.length(), theirs.prefix_len);
                assert!(p.prefix.contains(&theirs.prefix));
                assert_eq!(p.on_link, has(NdiscPrefixInfoFlags::ON_LINK));
                assert_eq!(p.autonomous, has(NdiscPrefixInfoFlags::ADDRCONF));
                assert_eq!(u64::from(p.valid), theirs.valid_lifetime.secs());
                assert_eq!(u64::from(p.preferred), theirs.preferred_lifetime.secs());
            }
            // smoltcp has no names for these: it gives the data.
            (
                NdOption::Nonce(nonce),
                Some(Ok(NdiscOptionRepr::Unknown {
                    type_: 14, data, ..
                })),
            ) => {
                assert_eq!(*nonce, data);
            }
            (
                NdOption::Dns(dns),
                Some(Ok(NdiscOptionRepr::Unknown {
                    type_: 25, data, ..
                })),
            ) => {
                assert_eq!(dns.lifetime.to_be_bytes(), data[2..6]);
                let servers: Vec<u8> = dns.iter().flat_map(|ip| ip.octets()).collect();
                assert_eq!(servers, data[6..]);
            }
            (NdOption::Malformed(25), Some(Ok(NdiscOptionRepr::Unknown { type_: 25, .. }))) => {
                assert!(units < 3 || units % 2 == 0);
            }
            (NdOption::Other(ours), Some(Ok(NdiscOptionRepr::Unknown { type_, .. }))) => {
                assert_eq!(*ours, type_);
            }
            // A redirected header, whose packet smoltcp reads too. We don't.
            (NdOption::Other(4), Some(_)) => {}
            // Both refuse the option, and smoltcp still takes the others.
            (NdOption::Malformed(3 | 5), Some(Err(_))) => {}
            (NdOption::Malformed(1 | 2), Some(Ok(_))) => {
                assert!(units > 1, "{got:?}");
                met.push(Difference::LinkLength);
            }
            (NdOption::Malformed(3), Some(Ok(NdiscOptionRepr::PrefixInformation(theirs)))) => {
                assert!(theirs.prefix_len > 128, "{got:?}");
                met.push(Difference::PrefixLength);
            }
            (NdOption::Malformed(3) | NdOption::Other(4), None) => {
                let least = match theirs.option_type() {
                    NdiscOptionType::PrefixInformation => 4,
                    _ => 6,
                };
                assert!(units < least, "{got:?}");
                met.push(Difference::OptionLength);
            }
            (ours, read) => panic!("option {kind}: {ours:?}, smoltcp reads {read:?}"),
        }
        rest = &rest[8 * usize::from(units)..];
    }
    assert!(rest.is_empty());
    // smoltcp refuses the message exactly for an option that it can't fit.
    assert_eq!(took, fits, "{got:?}");
    met
}

// ---- Seeds -------------------------------------------------------------

/// `net-frame`'s generated seeds: `aspis_net::testing`'s good frames and
/// bad ones, one frame for each known difference, the 256 prefix lengths'
/// edges, and the longest frame and input.
pub fn frame_seeds() -> Vec<(String, Vec<u8>)> {
    use testing::{
        announced, announcement_frame, datagram_frame, icmp, prefix_option, query, query_frame,
        solicitation_frame,
    };
    let slug = |name: &str| {
        name.to_ascii_lowercase()
            .replace(|c: char| !c.is_ascii_alphanumeric(), "-")
    };
    let mut out: Vec<(String, Vec<u8>)> = testing::good_frames()
        .into_iter()
        .map(|(name, frame)| (slug(name), frame))
        .collect();
    out.extend(
        testing::bad_frames()
            .into_iter()
            .map(|(name, frame, _)| (format!("bad-{}", slug(name)), frame)),
    );
    let mut add = |name: &str, frame: Vec<u8>| out.push((name.into(), frame));
    let option = |kind: u8, units: u8| {
        let mut o = vec![0; 8 * usize::from(units)];
        (o[0], o[1]) = (kind, units);
        [o, announced()].concat()
    };
    add(
        "differs-port-zero",
        datagram_frame(b"x")
            .with(|f| f.packet[2..4].fill(0))
            .octets(),
    );
    let mut coded = query(1000, Ipv6Addr::UNSPECIFIED, &[]);
    coded[1] = 1;
    add("differs-query-code", query_frame(coded).octets());
    add(
        "differs-query-version-1",
        query_frame(icmp(130, 0, &[0; 20])).octets(),
    );
    add(
        "differs-prefix-units",
        announcement_frame(&option(3, 3)).octets(),
    );
    add(
        "differs-redirected-units",
        announcement_frame(&option(4, 5)).octets(),
    );
    add(
        "differs-link-units",
        announcement_frame(&option(1, 2)).octets(),
    );
    for length in [0, 1, 63, 64, 65, 127, 128, 129, 192, 255] {
        let options = prefix_option(testing::GLOBAL, length, 0xc0, 600, 300);
        add(
            &format!("prefix-length-{length}"),
            announcement_frame(&options).octets(),
        );
    }
    add(
        "options-32",
        solicitation_frame()
            .with(|f| {
                f.packet.truncate(24);
                f.packet
                    .extend(testing::link_option(1, testing::PEER_MAC).repeat(32));
            })
            .octets(),
    );
    add("longest-frame", datagram_frame(&[0x5a; 1452]).octets());
    add("longest-input", vec![0x5a; FRAME_MAX]);
    out
}
