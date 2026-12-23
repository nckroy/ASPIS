// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The two flows of `network-time` in the table, and their random ports
//! (C34c; feature `time-flows`).

use std::{collections::BTreeSet, net::Ipv6Addr};

use aspis_net::{
    flows::Flows,
    policy::{
        Kind, NETWORK_SERVER, PRODUCTION, RANDOM_PORTS, ROWS, Reach, TEST_CLIENT, TEST_CONFINED,
        TIME_DATAGRAMS, TIME_SEGMENTS, row,
    },
    testing::watch::Rng,
};

const FAR: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 9, 9, 0, 0, 0, 1);

/// Roles are authority, so a new one is a decision: this test names each.
#[test]
fn a_production_build_has_three_flows() {
    assert_eq!(PRODUCTION, [NETWORK_SERVER, TIME_DATAGRAMS, TIME_SEGMENTS]);
    let tests = [TEST_CLIENT, TEST_CONFINED];
    assert_eq!(
        ROWS,
        [&[NETWORK_SERVER], &tests[..], &PRODUCTION[1..]].concat()[..]
    );
    let roles: BTreeSet<_> = ROWS.iter().map(|r| r.role).collect();
    assert_eq!(roles, (1..=5).collect(), "each is used once");
    for one in &ROWS {
        assert_eq!(row(one.role), Some(one));
        let time = one.role >= 4;
        assert_eq!((one.stranger, one.is_random()), (time, time));
        assert_eq!(one.reach == Reach::Unicast, one.role != 3);
        let to_4460 = one.role == 5;
        assert_eq!(one.kind == Kind::Segments, to_4460);
        assert_eq!(one.remote_port, to_4460.then_some(4460));
        assert!(one.allows(&"2001:db8:c75:3::1".parse().unwrap(), 4460));
    }
    assert_eq!((row(0), row(6)), (None, None));
}

#[test]
fn whom_they_may_talk_to() {
    for port in [1, 53, 123, 4460, 65535] {
        assert!(TIME_DATAGRAMS.allows(&FAR, port), "{port}");
        assert_eq!(TIME_SEGMENTS.allows(&FAR, port), port == 4460, "{port}");
    }
    for row in [TIME_DATAGRAMS, TIME_SEGMENTS] {
        assert!(!row.allows(&FAR, 0));
        for ip in ["::", "::1", "ff02::1", "ff0e::1", "::ffff:192.0.2.1"] {
            assert!(!row.allows(&ip.parse().unwrap(), 4460), "{ip}");
        }
    }
}

/// Each `open` is good for its own kind of row, and changes nothing for the
/// other.
#[test]
fn a_random_port_needs_random_octets() {
    let mut flows = Flows::new();
    for role in [None, Some(0), Some(4), Some(5), Some(6)] {
        assert_eq!(flows.open(role, 'a'), None, "{role:?}");
    }
    for role in [None, Some(0), Some(1), Some(2), Some(3), Some(6)] {
        assert_eq!(flows.open_random(role, 'a', &[1; 32]), None, "{role:?}");
    }
    assert_eq!(flows.held().count(), 0);
    let opened = flows.open(Some(1), 'n').unwrap();
    assert_eq!((opened.row, opened.port), (&NETWORK_SERVER, 51515));
    let opened = flows.open_random(Some(5), 't', &[1; 32]).unwrap();
    assert_eq!((opened.row, opened.before), (&TIME_SEGMENTS, None));
    assert_eq!(flows.port('t'), Some(opened.port));
    assert_eq!(flows.port('n'), Some(51515));
    assert_eq!(flows.port('x'), None);
    // The same octets give the same port, and others another.
    let port = |octet| {
        let mut flows = Flows::new();
        flows.open_random(Some(5), 't', &[octet; 32]).unwrap().port
    };
    assert_eq!(port(1), opened.port);
    assert_ne!(port(2), opened.port);
}

/// Every port of the range comes, and no fixed one, none of an open flow, and
/// not the flow's own until now.
#[test]
fn random_ports_are_distinct_and_in_range() {
    let fixed = [51515, 51516, 51517];
    let mut rng = Rng::seeded(1);
    let mut flows = Flows::new();
    let mut open: [Option<u16>; 2] = [None; 2];
    let mut came = BTreeSet::new();
    for n in 0..400_000 {
        let which = usize::from(rng.chance(50));
        let role = 4 + which as u32;
        if rng.chance(2) {
            assert_eq!(flows.close(role).is_some(), open[which].is_some());
            open[which] = None;
            assert_eq!(flows.port(role), None);
        }
        let opened = flows.open_random(Some(role), role, &rng.octets()).unwrap();
        let port = opened.port;
        assert!(RANDOM_PORTS.contains(&port) && port >= 49152, "{port}");
        assert!(!fixed.contains(&port), "{port}");
        assert!(!open.contains(&Some(port)), "the {n}th is {port} again");
        open[which] = Some(port);
        came.insert(port);
    }
    assert_eq!(came.len(), 16_384 - fixed.len());
}

/// The kind and both ports count, and UDP's ports aren't TCP's.
#[test]
fn whose_a_segment_is() {
    let mut flows = Flows::new();
    flows.open(Some(1), 'n');
    let udp = flows.open_random(Some(4), 'u', &[3; 32]).unwrap().port;
    let tcp = flows.open_random(Some(5), 't', &[4; 32]).unwrap().port;
    let is = |kind, port, remote| flows.receiver_of(kind, port, &FAR, remote);
    assert_eq!(is(Kind::Segments, tcp, 4460), Some('t'));
    assert_eq!(is(Kind::Datagrams, udp, 4460), Some('u'));
    assert_eq!(flows.receiver(udp, &FAR, 123), Some('u'));
    for (kind, port, remote) in [
        (Kind::Segments, tcp - 1, 4460),
        (Kind::Segments, tcp + 1, 4460),
        (Kind::Segments, tcp, 4459),
        (Kind::Segments, tcp, 4461),
        (Kind::Segments, tcp, 0),
        (Kind::Segments, udp, 4460),
        (Kind::Segments, 51515, 4460),
        (Kind::Segments, 0, 4460),
        (Kind::Datagrams, tcp, 4460),
        (Kind::Datagrams, udp + 1, 123),
        (Kind::Datagrams, udp - 1, 123),
        (Kind::Datagrams, udp, 0),
        (Kind::Datagrams, 0, 123),
    ] {
        assert_eq!(is(kind, port, remote), None, "{kind:?} {port} {remote}");
    }
    assert_eq!(flows.receiver(tcp, &FAR, 4460), None);
    // Nobody has its port once it is closed.
    assert_eq!(flows.close('t'), Some(&TIME_SEGMENTS));
    assert_eq!(flows.receiver_of(Kind::Segments, tcp, &FAR, 4460), None);
    assert_eq!(flows.receiver_of(Kind::Segments, 0, &FAR, 4460), None);
}

/// Another session takes the flow, with a port of its own.
#[test]
fn the_latest_open_has_the_flow() {
    let mut flows = Flows::new();
    let first = flows.open_random(Some(5), 'a', &[1; 32]).unwrap();
    let second = flows.open_random(Some(5), 'b', &[1; 32]).unwrap();
    assert_eq!(second.before, Some('a'));
    assert_ne!(second.port, first.port, "the same octets, and another port");
    assert_eq!((flows.of('a'), flows.port('a')), (None, None));
    let is = |port| flows.receiver_of(Kind::Segments, port, &FAR, 4460);
    assert_eq!((is(first.port), is(second.port)), (None, Some('b')));
}
