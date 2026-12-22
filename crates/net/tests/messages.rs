// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Each message, built and read back: what we send against the second
//! writer's octets, and what we take field by field.

use core::net::Ipv6Addr;

use aspis_net::{
    Address, Advertisement, Datagram, Dropped, Echo, Local, Mac, Message, Prefix, Query,
    addr::REPORT_ROUTERS,
    nd::{NdOption, Options},
    receive,
    send::{Outgoing, Path, Record, RecordKind, write},
    testing::*,
};

const UNSPECIFIED: Ipv6Addr = Ipv6Addr::UNSPECIFIED;

fn message(frame: &[u8]) -> Message<'_> {
    receive(frame, &LOCAL).unwrap().message
}

/// Writes a message from us to `destination`, whose card is the peer's or a
/// group's.
fn sent(source: Ipv6Addr, destination: Ipv6Addr, message: &Outgoing<'_>) -> Vec<u8> {
    let to = if destination.is_multicast() {
        Mac::of_group(&destination)
    } else {
        PEER_MAC
    };
    let path = Path {
        from: OUR_MAC,
        to,
        source,
        destination,
    };
    let mut out = [0xaa; 1514];
    let length = write(&mut out, &path, message).unwrap();
    // It fits its own length, and nothing shorter.
    assert_eq!(
        write(&mut out[..length].to_vec(), &path, message),
        Some(length)
    );
    for short in 0..length {
        assert_eq!(write(&mut vec![0; short], &path, message), None, "{short}");
    }
    out[..length].to_vec()
}

/// The second writer's frame from us.
fn expected(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    hops: u8,
    upper: u8,
    packet: Vec<u8>,
) -> Frame {
    Frame::new(destination, hops, upper, packet)
        .from(source)
        .with(|f| {
            f.from = OUR_MAC;
            if !destination.is_multicast() {
                f.to = PEER_MAC;
            }
        })
}

#[test]
fn what_we_send_is_what_the_second_writer_makes() {
    let solicitation = Outgoing::Solicitation {
        target: PEER,
        link: Some(OUR_MAC),
        nonce: None,
    };
    let packet = neighbor(135, 0, PEER, &link_option(1, OUR_MAC));
    assert_eq!(
        sent(OURS, group_of(PEER), &solicitation),
        expected(OURS, group_of(PEER), 255, 58, packet).octets()
    );

    let probe = Outgoing::Solicitation {
        target: TENTATIVE,
        link: None,
        nonce: Some([1, 2, 3, 4, 5, 6]),
    };
    let packet = neighbor(135, 0, TENTATIVE, &[14, 1, 1, 2, 3, 4, 5, 6]);
    assert_eq!(
        sent(UNSPECIFIED, group_of(TENTATIVE), &probe),
        expected(UNSPECIFIED, group_of(TENTATIVE), 255, 58, packet).octets()
    );

    for (solicited, replaces, flags) in
        [(true, true, 0x60), (true, false, 0x40), (false, true, 0x20)]
    {
        let advertisement = Outgoing::Advertisement {
            target: OURS,
            solicited,
            replaces,
            link: OUR_MAC,
        };
        let packet = neighbor(136, flags, OURS, &link_option(2, OUR_MAC));
        assert_eq!(
            sent(OURS, PEER, &advertisement),
            expected(OURS, PEER, 255, 58, packet).octets()
        );
    }

    let routers = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
    for (source, link) in [(OURS, Some(OUR_MAC)), (UNSPECIFIED, None)] {
        let mut body = vec![0; 4];
        body.extend(link.map(|l| link_option(1, l)).unwrap_or_default());
        assert_eq!(
            sent(source, routers, &Outgoing::RouterSolicitation { link }),
            expected(source, routers, 255, 58, icmp(133, 0, &body)).octets()
        );
    }

    let records = [
        Record {
            kind: RecordKind::Listening,
            group: group_of(OURS),
        },
        Record {
            kind: RecordKind::Left,
            group: group_of(GLOBAL),
        },
        Record {
            kind: RecordKind::Joined,
            group: group_of(TENTATIVE),
        },
    ];
    let mut body = vec![0, 0, 0, 3];
    for (kind, ip) in [(2, OURS), (3, GLOBAL), (4, TENTATIVE)] {
        body.extend([kind, 0, 0, 0]);
        body.extend(group_of(ip).octets());
    }
    assert_eq!(
        sent(
            OURS,
            REPORT_ROUTERS,
            &Outgoing::Report { records: &records }
        ),
        expected(OURS, REPORT_ROUTERS, 1, 58, icmp(143, 0, &body))
            .extension(0, &ALERT)
            .octets()
    );

    let reply = Outgoing::EchoReply {
        id: [0x12, 0x34, 0, 7],
        data: b"abcdefg",
        hop_limit: 64,
    };
    let packet = icmp(129, 0, b"\x12\x34\x00\x07abcdefg");
    assert_eq!(
        sent(GLOBAL, FAR, &reply),
        expected(GLOBAL, FAR, 64, 58, packet).octets()
    );

    for data in [&b""[..], b"x", b"hello", &[0x5a; 1452]] {
        let datagram = Outgoing::Datagram {
            source_port: 51515,
            destination_port: 4000,
            ecn: 2,
            data,
            hop_limit: 64,
        };
        let frame = expected(GLOBAL, FAR, 64, 17, udp(51515, 4000, data))
            .with(|f| f.first_word = 0x6020_0000);
        assert_eq!(sent(GLOBAL, FAR, &datagram), frame.octets());
    }
}

/// The other node takes what we send it.
#[test]
fn what_we_send_is_taken_at_the_other_end() {
    let addresses = [Address {
        ip: PEER,
        tentative: false,
    }];
    let other = Local {
        mac: PEER_MAC,
        max_frame: 1514,
        addresses: &addresses,
    };
    let frame = sent(
        OURS,
        PEER,
        &Outgoing::Advertisement {
            target: OURS,
            solicited: true,
            replaces: true,
            link: OUR_MAC,
        },
    );
    let got = receive(&frame, &other).unwrap();
    assert_eq!(
        (got.mac, got.source, got.destination),
        (OUR_MAC, OURS, PEER)
    );
    assert_eq!(
        got.message,
        Message::Advertisement(Advertisement {
            target: OURS,
            router: false,
            solicited: true,
            replaces: true,
            link: Some(OUR_MAC),
        })
    );
}

/// A datagram whose checksum would be 0 is sent with all ones, and taken.
#[test]
fn a_checksum_of_zero_is_sent_as_ones() {
    let mut found = 0;
    for n in 0..=u16::MAX {
        let datagram = Outgoing::Datagram {
            source_port: 4000,
            destination_port: 51515,
            ecn: 0,
            data: &n.to_be_bytes(),
            hop_limit: 64,
        };
        let path = Path {
            from: PEER_MAC,
            to: OUR_MAC,
            source: FAR,
            destination: GLOBAL,
        };
        let mut out = [0; 64];
        let length = write(&mut out, &path, &datagram).unwrap();
        assert_ne!(out[60..62], [0, 0]);
        if out[60..62] == [0xff, 0xff] {
            found += 1;
            assert!(receive(&out[..length], &LOCAL).is_ok());
        }
    }
    assert!(found > 0);
}

#[test]
fn a_packet_too_long_for_ipv6_is_refused() {
    let path = Path {
        from: OUR_MAC,
        to: PEER_MAC,
        source: GLOBAL,
        destination: FAR,
    };
    let datagram = |data| Outgoing::Datagram {
        source_port: 1,
        destination_port: 2,
        ecn: 0,
        data,
        hop_limit: 64,
    };
    let data = vec![0; 65_528];
    let mut out = vec![0; 70_000];
    assert_eq!(
        write(&mut out, &path, &datagram(&data[..65_527])),
        Some(54 + 65_535)
    );
    assert_eq!(write(&mut out, &path, &datagram(&data)), None);
}

#[test]
fn neighbors_messages_are_read() {
    let frame = solicitation_frame().octets();
    let Message::Solicitation(got) = message(&frame) else {
        panic!()
    };
    assert_eq!(
        (got.target, got.link, got.nonce),
        (OURS, Some(PEER_MAC), None)
    );

    let frame = probe_frame().octets();
    let Message::Solicitation(got) = message(&frame) else {
        panic!()
    };
    assert_eq!((got.target, got.link), (TENTATIVE, None));
    assert_eq!(got.nonce, Some(&[1, 2, 3, 4, 5, 6][..]));

    let frame = advertisement_frame().octets();
    assert_eq!(
        message(&frame),
        Message::Advertisement(Advertisement {
            target: PEER,
            router: false,
            solicited: true,
            replaces: true,
            link: Some(PEER_MAC),
        })
    );
}

/// The owner of an address says so from that address. So an advertisement
/// from our own address is another node's claim, and it must be heard,
/// whether our address is in use or still being checked.
#[test]
fn a_claim_on_our_own_address_is_heard() {
    for ip in [OURS, GLOBAL, TENTATIVE] {
        let frame = claim_frame(ip).octets();
        let got = receive(&frame, &LOCAL).unwrap();
        assert_eq!((got.source, got.mac), (ip, PEER_MAC));
        let Message::Advertisement(claim) = got.message else {
            panic!()
        };
        assert_eq!((claim.target, claim.link), (ip, Some(PEER_MAC)));
    }
}

#[test]
fn an_announcement_is_read() {
    let packet = announcement(0xc0, &announced());
    let frame = Frame::new(NODES, 255, 58, packet).octets();
    let Message::Router(got) = message(&frame) else {
        panic!()
    };
    assert_eq!((got.hop_limit, got.managed, got.other), (64, true, true));
    assert_eq!(
        (got.lifetime, got.reachable, got.retransmit),
        (1800, 30_000, 1000)
    );
    assert_eq!(got.link, Some(PEER_MAC));
    assert_eq!(got.options.malformed(), 0);
    let options: Vec<_> = got.options.collect();
    let [
        NdOption::SourceLink(_),
        NdOption::Mtu(1500),
        NdOption::Prefix(prefix),
        NdOption::Dns(dns),
    ] = options[..]
    else {
        panic!("{options:?}")
    };
    assert_eq!(Some(prefix.prefix), Prefix::new(GLOBAL, 64));
    assert!(prefix.on_link && prefix.autonomous);
    assert_eq!((prefix.valid, prefix.preferred), (86_400, 14_400));
    assert_eq!(dns.lifetime, 1800);
    assert_eq!(dns.iter().collect::<Vec<_>>(), [FAR]);
}

/// Every prefix length in an announcement: from 129 on the option is
/// skipped, and the rest of the announcement counts.
#[test]
fn every_prefix_length_in_an_announcement() {
    for length in 0..=255u8 {
        let mut options = prefix_option(GLOBAL, length, 0xc0, 1, 1);
        options.extend([5, 1, 0, 0, 0, 0, 5, 0]);
        let frame = announcement_frame(&options).octets();
        let Message::Router(got) = message(&frame) else {
            panic!()
        };
        let read: Vec<_> = got.options.collect();
        assert_eq!(read[1], NdOption::Mtu(1280));
        match Prefix::new(GLOBAL, length) {
            Some(prefix) => {
                assert!(matches!(read[0], NdOption::Prefix(p) if p.prefix == prefix));
                assert_eq!(got.options.malformed(), 0);
            }
            None => {
                assert_eq!(read[0], NdOption::Malformed(3), "{length}");
                assert_eq!(got.options.malformed(), 1);
            }
        }
    }
}

#[test]
fn options_of_a_wrong_length_are_skipped() {
    let long = |kind: u8, units: u8| {
        let mut out = vec![0; 8 * usize::from(units)];
        (out[0], out[1]) = (kind, units);
        out
    };
    for (kind, units) in [
        (1, 2),
        (2, 2),
        (3, 3),
        (3, 5),
        (5, 2),
        (25, 1),
        (25, 2),
        (25, 4),
    ] {
        let octets = long(kind, units);
        let read: Vec<_> = Options::new(&octets).unwrap().collect();
        assert_eq!(read, [NdOption::Malformed(kind)], "{kind} {units}");
    }
    assert_eq!(
        Options::new(&long(99, 7)).unwrap().collect::<Vec<_>>(),
        [NdOption::Other(99)]
    );
    // The most options that are taken.
    let most = long(99, 1).repeat(32);
    assert_eq!(Options::new(&most).unwrap().count(), 32);
    assert_eq!(
        Options::new(&long(99, 1).repeat(33)),
        Err(Dropped::NdOptionCount)
    );
}

#[test]
fn queries_are_read() {
    let read = |packet| {
        let frame = query_frame(packet).octets();
        let Message::Query(got) = message(&frame) else {
            panic!()
        };
        got
    };
    let general = |code| query(code, UNSPECIFIED, &[]);
    // RFC 9777, section 5.1.3: from 2^15 on, (mant | 0x1000) << (exp + 3).
    for (code, delay) in [
        (0, 0),
        (10_000, 10_000),
        (0x7fff, 0x7fff),
        (0x8000, 0x8000),
        (0x8001, 0x8008),
        (0xffff, 0x1fff << 10),
    ] {
        let wanted = Query {
            group: None,
            max_delay: delay,
            version_1: false,
        };
        assert_eq!(read(general(code)), wanted, "{code:#x}");
    }
    let group = group_of(OURS);
    assert_eq!(read(query(5, group, &[FAR, PEER])).group, Some(group));
    // Octets after the sources are ignored.
    let mut more = query(5, group, &[FAR]);
    more.extend([0xee; 5]);
    assert_eq!(read(more).group, Some(group));
    // In version 1 the field is the delay itself.
    let mut old = general(0xffff);
    old.truncate(24);
    assert_eq!(
        read(old),
        Query {
            group: None,
            max_delay: 0xffff,
            version_1: true
        }
    );
}

#[test]
fn echoes_and_datagrams_are_read() {
    let frame = echo_frame(b"abcdefg").octets();
    let id = [0x12, 0x34, 0, 7];
    assert_eq!(
        message(&frame),
        Message::Echo(Echo {
            id,
            data: b"abcdefg"
        })
    );

    for ecn in 0..4u8 {
        let frame = datagram_frame(b"hello")
            // The other six bits of the traffic class, and a flow label.
            .with(|f| f.first_word = 0x6fc1_2345 | u32::from(ecn) << 20)
            .octets();
        let wanted = Datagram {
            source_port: 4000,
            destination_port: 51515,
            ecn,
            data: b"hello",
        };
        assert_eq!(message(&frame), Message::Datagram(wanted));
    }
}

/// What a UDP packet has after its own length isn't part of the datagram.
#[test]
fn octets_after_a_datagram_are_ignored() {
    let frame = datagram_frame(b"hello")
        .with(|f| f.packet.extend([0xee; 4]))
        .octets();
    let Message::Datagram(got) = message(&frame) else {
        panic!()
    };
    assert_eq!(got.data, b"hello");
}

/// Four headers and 256 octets are the most that is walked over.
#[test]
fn the_most_extension_headers() {
    let hello = || datagram_frame(b"hello");
    let four = (0..4).fold(hello(), |f, _| f.extension(60, &PADDING));
    assert!(receive(&four.octets(), &LOCAL).is_ok());
    let long = [&[31][..], &[0; 254]].concat();
    assert!(receive(&hello().extension(60, &long).octets(), &LOCAL).is_ok());
}
