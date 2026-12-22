// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The methods between network servers ("Protocol methods").

mod common;

use aspis_call::protocol::{ProtocolMethod, is_protocol};
use aspis_rpc::{
    Error,
    peer::{ExportReadReply, MAX_READ, PeerMethod, PeerRequest},
};
use common::encoded;
use idl_rt::{view::Unknown, wire::EncodeError};

#[test]
fn the_numbers() {
    let all = PeerMethod::ALL.map(|m| (m.number(), m.name(), m.one_way()));
    let want = [
        (0xFF05, "export_release", true),
        (0xFF06, "export_read", false),
        (0xFF07, "export_ended", true),
        (0xFF0A, "peer_hello", true),
    ];
    assert_eq!(all, want);
    for n in 0..=u16::MAX {
        let ours = PeerMethod::from_number(n);
        assert_eq!(ours.is_some(), all.iter().any(|m| m.0 == n));
        // No number is a session's method too.
        assert!(ours.is_none() || (is_protocol(n) && ProtocolMethod::from_number(n).is_none()));
    }
}

#[test]
fn each_body() {
    let release = |delta| PeerRequest::ExportRelease { export: 5, delta };
    let read = |length| PeerRequest::ExportRead {
        export: 5,
        offset: 4096,
        length,
    };
    let bodies = [
        (release(1), 12),
        (release(u32::MAX), 12),
        (read(1), 20),
        (read(MAX_READ), 20),
        (PeerRequest::ExportEnded { export: 5 }, 8),
        (PeerRequest::PeerHello { holds: [0; 16] }, 16),
        (PeerRequest::PeerHello { holds: [0xA5; 16] }, 16),
    ];
    for (body, len) in bodies {
        let octets = encoded(64, |w| body.encode(w)).unwrap();
        assert_eq!(octets.len(), len);
        assert_eq!(PeerRequest::decode(body.method(), &octets, 0), Ok(body));
        // None of them takes a capability.
        let with = PeerRequest::decode(body.method(), &octets, 1);
        assert_eq!(with, Err(Error::Capabilities));
    }
    for body in [release(0), read(0), read(MAX_READ + 1)] {
        assert_eq!(encoded(64, |w| body.encode(w)), Err(EncodeError::Bounds));
    }
}

#[test]
fn a_page_at_its_limit_and_one_past() {
    let page = vec![0x5A; MAX_READ as usize + 1];
    let reply = |n: usize| ExportReadReply {
        octets: &page[..n],
        unknown: Unknown::default(),
    };
    let room = page.len() + 16;
    for n in [0, 1, MAX_READ as usize] {
        let octets = encoded(room, |w| reply(n).encode(w)).unwrap();
        assert_eq!(ExportReadReply::decode(&octets, 0), Ok(reply(n)));
        assert_eq!(
            ExportReadReply::decode(&octets, 1),
            Err(Error::Capabilities)
        );
    }
    let over = encoded(room, |w| reply(page.len()).encode(w));
    assert_eq!(over, Err(EncodeError::Bounds));
    let mut octets = (page.len() as u32).to_be_bytes().to_vec();
    octets.extend(&page);
    octets.extend([0; 4]);
    assert_eq!(ExportReadReply::decode(&octets, 0), Err(Error::TooLarge));
}
