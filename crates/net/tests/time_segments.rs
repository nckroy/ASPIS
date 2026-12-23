// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! TCP segments on the wire (C34c; feature `time-flows`): what is written over
//! a client's header, and what of a frame is checked.

use aspis_net::{
    Dropped, Mac, Message, Received, Segment, receive,
    send::{Outgoing, Path, write},
    testing::{
        FAR, Frame, GLOBAL, LOCAL, NODES, OUR_MAC, PEER_MAC, TENTATIVE, bad_frames, checksum,
        good_frames,
    },
};

/// A segment as a client writes it, with anything for its ports and its
/// checksum.
fn header(ports: [u8; 4], sum: [u8; 2]) -> Vec<u8> {
    let mut out = ports.to_vec();
    out.extend([0xA1, 0xA2, 0xA3, 0xA4, 0xB1, 0xB2, 0xB3, 0xB4]);
    // 5 words, all flags, the window, the checksum and the urgent pointer.
    out.extend([0x5F, 0xFF, 0x40, 0x01, sum[0], sum[1], 0x77, 0x78]);
    out
}

const PATH: Path = Path {
    from: OUR_MAC,
    to: PEER_MAC,
    source: GLOBAL,
    destination: FAR,
};

fn written(octets: &[u8], ecn: u8) -> Option<Vec<u8>> {
    let mut out = [0xEE; 1514];
    let message = Outgoing::Segment {
        source_port: 0xC123,
        destination_port: 4460,
        ecn,
        octets,
        hop_limit: 61,
    };
    let length = write(&mut out, &PATH, &message)?;
    Some(out[..length].to_vec())
}

/// Both ports and the checksum are the server's, whatever the client wrote,
/// and all else is the client's.
#[test]
fn a_header_that_lies() {
    let truth = written(&header([0xC1, 0x23, 0x11, 0x6C], [0, 0]), 2).unwrap();
    for (ports, sum) in [
        ([0; 4], [0; 2]),
        ([0xFF; 4], [0xFF; 2]),
        // The network server's port, to port 22.
        ([0xC9, 0x3B, 0, 22], [0x12, 0x34]),
        ([0xC1, 0x23, 0x11, 0x6C], [truth[70], truth[71]]),
    ] {
        assert_eq!(written(&header(ports, sum), 2).unwrap(), truth);
    }
    assert_eq!(truth.len(), 14 + 40 + 20);
    assert_eq!(truth[20..22], [6, 61], "TCP, and the hop limit");
    assert_eq!(truth[15], 0x20, "ECN's bits");
    let segment = &truth[54..];
    assert_eq!(segment[..4], [0xC1, 0x23, 0x11, 0x6C]);
    let own = header([0; 4], [0; 2]);
    assert_eq!((&segment[4..16], &segment[18..]), (&own[4..16], &own[18..]));
    assert_eq!(checksum(GLOBAL, FAR, 6, segment), 0);
    // Only ECN's two bits go out.
    let more = written(&header([0; 4], [0; 2]), 0xFE).unwrap();
    assert_eq!(more, truth);
}

#[test]
fn segments_of_any_length() {
    let mut octets = header([0; 4], [0; 2]);
    for length in 0..20 {
        assert_eq!(written(&octets[..length], 0), None, "{length} octets");
    }
    octets.extend((0..1440).map(|n| n as u8));
    for length in [20, 21, 22, 40, 1231, 1232, 1452, 1460] {
        let out = written(&octets[..length], 0).unwrap();
        assert_eq!(out.len(), 54 + length);
        assert_eq!(out[18..20], (length as u16).to_be_bytes());
        assert_eq!(checksum(GLOBAL, FAR, 6, &out[54..]), 0, "{length} octets");
        assert_eq!(out[74..], octets[20..length]);
    }
    // One more doesn't fit the frame.
    assert_eq!(written(&[0; 1461], 0), None);
}

/// Zero is a checksum like any other in TCP. UDP writes 0xffff for it.
#[test]
fn a_checksum_of_zero() {
    let mut octets = [header([0; 4], [0; 2]), vec![0; 2]].concat();
    let sum = written(&octets, 0).unwrap()[70..72].to_vec();
    octets[20..].copy_from_slice(&sum);
    let out = written(&octets, 0).unwrap();
    assert_eq!(out[70..72], [0, 0]);
    assert_eq!(checksum(GLOBAL, FAR, 6, &out[54..]), 0);
}

/// A frame from `FAR` to us, with a right checksum.
fn frame(segment: &[u8]) -> Frame {
    let mut packet = segment.to_vec();
    if packet.len() >= 20 {
        packet[16..18].fill(0);
        let sum = checksum(FAR, GLOBAL, 6, &packet).to_be_bytes();
        packet[16..18].copy_from_slice(&sum);
    }
    let frame = Frame::new(GLOBAL, 60, 6, packet).from(FAR);
    frame.with(|f| f.sum = false)
}

fn read(frame: &Frame) -> Result<Vec<u8>, Dropped> {
    match receive(&frame.octets(), &LOCAL)?.message {
        Message::Segment(s) => {
            assert_eq!((s.source_port, s.destination_port), (4460, 0xC123));
            Ok(s.octets.to_vec())
        }
        other => panic!("{other:?}"),
    }
}

const IN: [u8; 4] = [0x11, 0x6C, 0xC1, 0x23];

#[test]
fn a_segment_comes_whole() {
    for more in [0, 1, 700, 1440] {
        let segment = [header(IN, [0; 2]), vec![0x5A; more]].concat();
        let f = frame(&segment);
        assert_eq!(read(&f).unwrap(), f.packet);
        // Padding belongs to nobody.
        if more < 1440 {
            let padded = f.clone().with(|f| f.padding = vec![1; 6]);
            assert_eq!(read(&padded).unwrap(), f.packet);
        }
    }
    let f = frame(&header(IN, [0; 2])).with(|f| f.first_word = 0x6030_0000);
    let octets = f.octets();
    let got = receive(&octets, &LOCAL).unwrap();
    let message = Message::Segment(Segment {
        source_port: 4460,
        destination_port: 0xC123,
        ecn: 3,
        octets: &f.packet,
    });
    let (mac, source, destination) = (Mac(PEER_MAC.0), FAR, GLOBAL);
    let whole = Received {
        mac,
        source,
        destination,
        message,
    };
    assert_eq!(got, whole);
    // Options before it are walked over, as before a datagram.
    let f = f.extension(60, &[0, 1, 4, 0, 0, 0, 0]);
    assert!(read(&f).is_ok());
}

#[test]
fn bad_segments() {
    let good = frame(&[header(IN, [0; 2]), vec![7; 30]].concat());
    for length in 0..20 {
        let cut = good.clone().with(|f| f.packet.truncate(length));
        assert_eq!(read(&cut), Err(Dropped::TcpLength), "{length} octets");
    }
    for at in 0..good.packet.len() {
        for bit in 0..8 {
            let bad = good.clone().with(|f| f.packet[at] ^= 1 << bit);
            assert_eq!(read(&bad), Err(Dropped::TcpChecksum), "octet {at}");
        }
    }
    // The checksum covers both addresses. A right one is wrong for another.
    let next = |ip: std::net::Ipv6Addr| std::net::Ipv6Addr::from_bits(ip.to_bits() + 1);
    let other = good.clone().from(next(FAR));
    assert_eq!(read(&other), Err(Dropped::TcpChecksum));
    for not_ours in [next(GLOBAL), TENTATIVE] {
        let other = good.clone().with(|f| f.destination = not_ours);
        assert_eq!(read(&other), Err(Dropped::Destination), "{not_ours}");
    }
    // For another source or destination with a right checksum.
    let summed = |source, destination| {
        let mut packet = good.packet.clone();
        packet[16..18].fill(0);
        let sum = checksum(source, destination, 6, &packet).to_be_bytes();
        packet[16..18].copy_from_slice(&sum);
        let frame = Frame::new(destination, 60, 6, packet).from(source);
        frame.with(|f| f.sum = false)
    };
    assert!(read(&summed(next(FAR), GLOBAL)).is_ok());
    let none = std::net::Ipv6Addr::UNSPECIFIED;
    for (source, destination, why) in [
        (GLOBAL, GLOBAL, Dropped::OwnSource),
        (none, GLOBAL, Dropped::SourceUnspecified),
        (FAR, NODES, Dropped::TcpGroup),
    ] {
        assert_eq!(read(&summed(source, destination)), Err(why));
    }
}

/// Everything but TCP is as without the feature.
#[test]
fn other_frames_are_the_same() {
    for (name, octets) in good_frames() {
        assert!(receive(&octets, &LOCAL).is_ok(), "{name}");
    }
    for (name, octets, why) in bad_frames() {
        let why = if name == "TCP" {
            Dropped::TcpLength
        } else {
            why
        };
        assert_eq!(receive(&octets, &LOCAL).unwrap_err(), why, "{name}");
    }
    assert_eq!(Dropped::ALL.len(), Dropped::NAMES.len());
    for (n, why) in Dropped::ALL.iter().enumerate() {
        assert_eq!((*why as usize, why.name()), (n, Dropped::NAMES[n]));
    }
}
