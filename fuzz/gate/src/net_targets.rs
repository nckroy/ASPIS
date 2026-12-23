// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C75's targets (ADR 0068, rules 4 and 5): `net-frame`, one frame from the
//! network, [`net-stack`](stack), a node on a link, and `net-dhcp`, one
//! message from a DHCPv6 server.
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
//! The gate builds `aspis-net` with `time-flows` (C34c), so TCP segments come
//! in too. **No program that is shipped has that feature yet.**
//!
//! A message of a kind that `aspis-net` also sends is written again, and
//! must read back the same.
//!
//! # `net-dhcp`
//!
//! The first octet picks which of our six questions is open, or none: its
//! remainder by 7. The rest is a message. The exchange is a fixed one
//! (`testing::dhcp`), with its own names and transaction number, so nothing
//! here depends on how a node makes its name. A fuzzer can't guess that
//! number, so each message is read twice: as it is, and with its first four
//! octets made right.
//!
//! **The oracle is a second reader,** `testing::dhcp::read_answer`. It is
//! written from the RFCs' text too, but takes a message apart into a tree
//! first, and shares no code with the codec. Both must say the same of any
//! message: the same values, or the same reason to ignore it. What is taken
//! must also be in its range, and must read back the same when a server
//! writes it again. No independent codec is good enough for more: the plan
//! compares with real servers instead.

use std::net::Ipv6Addr;

use aspis_net::{
    Dropped, Mac, Message, Received,
    dhcp::{
        Ignored,
        message::{Answer, Exchange, MESSAGE_MAX, Question, read},
    },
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
        NdiscPrefixInfoFlags, NdiscRepr, NdiscRouterFlags, TcpPacket, TcpRepr, UdpPacket, UdpRepr,
    },
};

use crate::KIB;

/// The longest input: an Ethernet frame of 1,514 octets, and 1 KiB more.
pub const FRAME_MAX: usize = 1514 + KIB;

/// The longest input of `net-dhcp`: the pick, the longest message, and 1 KiB
/// more.
pub const DHCP_MAX: usize = 1 + MESSAGE_MAX + KIB;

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
        Message::Segment(_) => "segment",
    }
    fn difference(d: Difference) {
        Difference::PortZero => "differs-port-zero",
        Difference::QueryCode => "differs-query-code",
        Difference::QueryVersion1 => "differs-query-version-1",
        Difference::OptionLength => "differs-option-length",
        Difference::LinkLength => "differs-link-length",
        Difference::PrefixLength => "differs-prefix-length",
        Difference::SegmentPortZero => "differs-segment-port-zero",
        Difference::SegmentHeader => "differs-segment-header",
        Difference::SegmentFlags => "differs-segment-flags",
        Difference::SegmentOptions => "differs-segment-options",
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
    /// It refuses a segment from or to port 0. `aspis-net`'s flows do.
    SegmentPortZero,
    /// It refuses a segment whose header says that it is shorter than 20
    /// octets, or longer than the segment. **`aspis-net` reads no more of a
    /// segment than its ports and its checksum,** and the client that speaks
    /// TCP the rest. So also with the two below.
    SegmentHeader,
    /// It refuses more than one of SYN, FIN and RST.
    SegmentFlags,
    /// It refuses an option that is cut or has a wrong length.
    SegmentOptions,
}

/// Every kind: what is taken, the differences, and each reason to drop.
pub const FRAME_KINDS: [&str; TAKEN.len() + Dropped::NAMES.len()] = joined(TAKEN, Dropped::NAMES);

/// One table after the other. `N` is the length of both.
const fn joined<const N: usize>(
    first: &[&'static str],
    second: &[&'static str],
) -> [&'static str; N] {
    assert!(first.len() + second.len() == N);
    let mut all = [""; N];
    let mut i = 0;
    while i < N {
        all[i] = if i < first.len() {
            first[i]
        } else {
            second[i - first.len()]
        };
        i += 1;
    }
    all
}

kinds! {
    /// What `net-dhcp` can take: an answer to each question, and what is in
    /// it.
    const ANSWERED = [
        "with-status",
        "with-preference",
        "with-group",
        "with-group-status",
        "with-grant",
        "with-name-servers",
        "with-refresh",
        "with-solicit-wait",
        "with-information-wait",
    ];
    fn answered(question: &Question) {
        Question::Solicit { .. } => "offer",
        Question::Request { .. } => "answer-to-request",
        Question::Renew { .. } => "answer-to-renew",
        Question::Rebind { .. } => "answer-to-rebind",
        Question::Decline { .. } => "answer-to-decline",
        Question::Information => "settings",
    }
}

/// Every kind of `net-dhcp`: what is taken, and each reason that the reader
/// has to ignore a message.
pub const DHCP_KINDS: [&str; ANSWERED.len() + Ignored::READER_NAMES.len()] =
    joined(ANSWERED, Ignored::READER_NAMES);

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

/// `net-dhcp`.
pub fn dhcp(input: &[u8]) {
    dhcp_kinds(input);
}

/// The kinds an input reaches in `net-dhcp`, as it is and with its first
/// four octets made right.
pub fn dhcp_kinds(input: &[u8]) -> Vec<&'static str> {
    let Some((pick, message)) = input.split_first() else {
        return vec![];
    };
    // The seventh pick has no exchange.
    let open = testing::dhcp::exchanges()
        .get(usize::from(*pick) % 7)
        .copied();
    let check = |message: &[u8]| judge_dhcp(open.as_ref(), message, read(open.as_ref(), message));
    let mut kinds = check(message);
    if let Some(open) = &open
        && message.len() >= 4
    {
        let mut repaired = message.to_vec();
        repaired[0] = testing::dhcp::answers(&open.question);
        repaired[1..4].copy_from_slice(&open.transaction);
        if repaired != message {
            kinds.extend(check(&repaired));
        }
    }
    kinds
}

/// Holds what the reader says of a message, `got`, to the second reader, and
/// gives the kinds that it reaches. `tests/oracles.rs` gives it wrong
/// answers too.
pub fn judge_dhcp(
    open: Option<&Exchange>,
    message: &[u8],
    got: Result<Answer, Ignored>,
) -> Vec<&'static str> {
    assert_eq!(got, testing::dhcp::read_answer(open, message));
    let (answer, open) = match (got, open) {
        (Err(why), _) => return vec![why.name()],
        (Ok(_), None) => panic!("an answer to no question"),
        (Ok(answer), Some(open)) => (answer, open),
    };
    // Each value is in its range, whatever both readers say.
    assert!((3..=130).contains(&answer.server.octets().len()));
    for wait in [answer.solicit_wait, answer.information_wait] {
        assert!(wait.is_none_or(|s| (60..=86_400).contains(&s)));
    }
    if let Some(group) = &answer.group {
        assert!(group.t1 <= group.t2 || group.t2 == 0);
        let mut grants = group.grants.iter().flatten();
        assert!(grants.all(|g| g.preferred <= g.valid));
    }
    // A server that writes it again says the same.
    let copy = testing::dhcp::again(open, &answer);
    assert_eq!(read(Some(open), &copy), Ok(answer));

    let group = answer.group.as_ref();
    let has = [
        (answer.status.0 != 0, "with-status"),
        (answer.preference != 0, "with-preference"),
        (group.is_some(), "with-group"),
        (group.is_some_and(|g| g.status.0 != 0), "with-group-status"),
        (group.is_some_and(|g| g.grants[0].is_some()), "with-grant"),
        (answer.name_servers[0].is_some(), "with-name-servers"),
        (answer.refresh.is_some(), "with-refresh"),
        (answer.solicit_wait.is_some(), "with-solicit-wait"),
        (answer.information_wait.is_some(), "with-information-wait"),
    ];
    let mut kinds = vec![answered(&open.question)];
    kinds.extend(has.into_iter().filter_map(|(is, kind)| is.then_some(kind)));
    kinds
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
        Message::Segment(s) => Outgoing::Segment {
            source_port: s.source_port,
            destination_port: s.destination_port,
            ecn: s.ecn,
            octets: s.octets,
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
    if let Message::Segment(s) = got.message
        && s.octets[16..18] == [0xff; 2]
    {
        // Two sums are right if either is, and the writer takes the other.
        assert_eq!(out[70..72], [0; 2]);
        out[70..72].fill(0xff);
    }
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
        IpProtocol::Tcp => {
            let Message::Segment(ours) = got.message else {
                panic!("smoltcp reads TCP: {got:?}")
            };
            assert_eq!(packet.traffic_class() & 3, ours.ecn);
            segment(ours.octets, rest, &ip, &checksums)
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

/// Compares a TCP segment that `aspis-net` took, `ours`, with what smoltcp
/// reads in `packet`. It refuses one exactly for the reasons that
/// [`Difference`] has.
fn segment(
    ours: &[u8],
    packet: &[u8],
    ip: &Ipv6Repr,
    checksums: &ChecksumCapabilities,
) -> Vec<Difference> {
    assert_eq!(ours, packet, "it comes whole");
    let header = 4 * usize::from(packet[12] >> 4);
    let tcp = TcpPacket::new_checked(packet);
    assert_eq!(tcp.is_err(), header < 20 || header > packet.len());
    let Ok(tcp) = tcp else {
        return vec![Difference::SegmentHeader];
    };
    let (from, to) = (ip.src_addr.into(), ip.dst_addr.into());
    assert!(tcp.verify_checksum(&from, &to));
    let of = [tcp.syn(), tcp.fin(), tcp.rst()];
    let reasons = [
        (
            tcp.src_port() == 0 || tcp.dst_port() == 0,
            Difference::SegmentPortZero,
        ),
        (
            of.into_iter().filter(|f| *f).count() > 1,
            Difference::SegmentFlags,
        ),
        (bad_options(&packet[20..header]), Difference::SegmentOptions),
    ];
    let met: Vec<_> = reasons.into_iter().filter(|r| r.0).map(|r| r.1).collect();
    let read = TcpRepr::parse(&tcp, &from, &to, checksums);
    assert_eq!(read.is_err(), !met.is_empty(), "{read:?}");
    if let Ok(read) = read {
        assert_eq!(read.payload, &packet[header..]);
    }
    met
}

/// Whether smoltcp can't read these options of a TCP header. This is a walk
/// of its own.
fn bad_options(mut octets: &[u8]) -> bool {
    loop {
        match octets {
            [] | [0, ..] => return false,
            [1, rest @ ..] => octets = rest,
            [kind, length, ..] => {
                let length = usize::from(*length);
                let fits = match kind {
                    2 => length == 4,
                    3 => length == 3,
                    4 => length == 2,
                    // 1 to 4 pairs of numbers, or more.
                    5 => length >= 10 && length % 8 == 2,
                    _ => length >= 2,
                };
                if !fits || length > octets.len() {
                    return true;
                }
                octets = &octets[length..];
            }
            [_] => return true,
        }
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

/// A name in the form that seeds' names have.
fn slug(name: &str) -> String {
    name.to_ascii_lowercase()
        .replace(|c: char| !c.is_ascii_alphanumeric(), "-")
}

/// `net-dhcp`'s generated seeds: `aspis_net::testing`'s good answers and bad
/// ones, an answer with everything in it to each question, the edges of the
/// bounds, and the longest message and input.
pub fn dhcp_seeds() -> Vec<(String, Vec<u8>)> {
    use testing::dhcp::{
        LEASED, NAMES, SERVER, address, answer, bad_answers, exchanges, good_answers, group,
        leased, name_servers, number, option, status, unknown,
    };
    let framed = |open: Option<&Exchange>, message: Vec<u8>| {
        let pick = open.map_or(6, |open| {
            let place = exchanges().iter().position(|e| e == open);
            place.expect("one of the six") as u8
        });
        [vec![pick], message].concat()
    };
    let mut out = Vec::new();
    for good in good_answers() {
        out.push((slug(good.name), framed(Some(&good.exchange), good.octets)));
    }
    for (name, open, octets, _) in bad_answers() {
        out.push((format!("bad-{}", slug(name)), framed(open.as_ref(), octets)));
    }
    let everything = [
        option(7, &[255]),
        status(6, "text"),
        group(
            0,
            1,
            2,
            &[
                status(5, ""),
                address(LEASED, 0, 0, &[status(0, "")]),
                address(NAMES, 1, u32::MAX, &[]),
            ],
        ),
        name_servers(&[NAMES, LEASED]),
        number(32, 600),
        number(82, 3601),
        number(83, 60),
    ];
    let all = exchanges();
    for (i, open) in all.iter().enumerate() {
        let octets = answer(open, &SERVER, &everything);
        out.push((format!("everything-{i}"), framed(Some(open), octets)));
    }
    let [_, request, ..] = &all;
    let mut add = |name: &str, more: &[Vec<u8>]| {
        let octets = answer(request, &SERVER, more);
        out.push((name.into(), framed(Some(request), octets)));
    };
    add("options-64", &[leased(), unknown(60)]);
    add("options-most", &[unknown((MESSAGE_MAX - 40) / 4)]);
    let many = vec![address(LEASED, 1, 1, &[]); 49];
    add("addresses-49", &[group(0, 0, 0, &many)]);
    let used = answer(request, &SERVER, &[]).len() + 4;
    add(
        "longest-message",
        &[option(1000, &vec![0x5a; MESSAGE_MAX - used])],
    );
    out.push(("wrong-header".into(), {
        let mut octets = framed(Some(request), answer(request, &SERVER, &[leased()]));
        octets[1..5].fill(0);
        octets
    }));
    out.push(("longest-input".into(), vec![0x5a; DHCP_MAX]));
    out.push(("nothing".into(), vec![0]));
    out
}

/// `net-frame`'s generated seeds: `aspis_net::testing`'s good frames and
/// bad ones, one frame for each known difference, the 256 prefix lengths'
/// edges, and the longest frame and input.
pub fn frame_seeds() -> Vec<(String, Vec<u8>)> {
    use testing::{
        announced, announcement_frame, datagram_frame, icmp, prefix_option, query, query_frame,
        solicitation_frame,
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
    out.extend(segment_seeds());
    out
}

/// TCP segments (C34c), from port 4460: good ones, one for each reason to
/// drop one, and one for each known difference.
fn segment_seeds() -> Vec<(String, Vec<u8>)> {
    use testing::{FAR, Frame, GLOBAL, NODES, tcp};
    let mut out = Vec::new();
    // `flags`, and options that are padded to whole words.
    let segment = |flags: u8, options: &[u8], data: &[u8]| {
        let mut options = options.to_vec();
        options.resize(options.len().next_multiple_of(4), 0);
        let mut packet = tcp(4460, 50_000, &[&options, data].concat());
        packet[12] = ((5 + options.len() / 4) as u8) << 4;
        packet[13] = flags;
        packet
    };
    let frame = |to: Ipv6Addr, packet: Vec<u8>| {
        let frame = Frame::new(to, 60, 6, packet).from(FAR);
        // `repair` knows where TCP has its checksum.
        let mut octets = frame.with(|f| f.sum = false).octets();
        testing::repair(&mut octets);
        octets
    };
    let mut add = |name: &str, octets| out.push((format!("segment-{name}"), octets));
    let mss: &[u8] = &[2, 4, 4, 0xc4];
    for (name, flags, options, data) in [
        ("syn-ack", 0x12, mss, &b""[..]),
        ("data", 0x18, &[], b"a server hello"),
        ("ack", 0x10, &[], b""),
        ("fin", 0x11, &[], b""),
        ("reset", 0x04, &[], b""),
        ("sack", 0x10, &[1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 9], b""),
        ("longest", 0x10, &[], &[0x16; 1440]),
    ] {
        add(name, frame(GLOBAL, segment(flags, options, data)));
    }
    let bare = || segment(0x10, &[], b"");
    // The sum of this one can be written in two ways.
    let mut either = bare();
    let made = frame(GLOBAL, either.clone());
    let sum = u16::from_be_bytes([made[70], made[71]]);
    // Its urgent pointer is 0, and takes the rest up.
    either[18..20].copy_from_slice(&sum.to_be_bytes());
    let mut either = frame(GLOBAL, either);
    assert_eq!(either[70..72], [0; 2]);
    either[70..72].fill(0xff);
    add("sum-of-ones", either);

    add("bad-19", frame(GLOBAL, bare()[..19].to_vec()));
    let mut wrong = frame(GLOBAL, bare());
    wrong[58] ^= 1;
    add("bad-checksum", wrong);
    add("bad-group", frame(NODES, bare()));

    let changed = |at: usize, value: u8| {
        let mut packet = bare();
        packet[at] = value;
        frame(GLOBAL, packet)
    };
    add("differs-short-header", changed(12, 0x40));
    add("differs-long-header", changed(12, 0x60));
    add("differs-flags", changed(13, 0x07));
    let mut nobody = bare();
    nobody[..2].fill(0);
    add("differs-port-zero", frame(GLOBAL, nobody));
    for (name, options) in [
        ("cut", &[1, 1, 1, 8][..]),
        ("short", &[8, 1, 0, 0]),
        ("mss", &[2, 3, 0, 0]),
        ("scale", &[3, 4, 0, 0]),
        ("sack", &[5, 6, 0, 0, 0, 0, 0, 0]),
    ] {
        add(
            &format!("differs-option-{name}"),
            frame(GLOBAL, segment(0x12, options, b"")),
        );
    }
    out
}
