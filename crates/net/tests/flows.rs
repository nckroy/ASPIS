// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The flow table and its policy.

use std::{collections::BTreeSet, net::Ipv6Addr};

use aspis_net::{
    flows::Flows,
    policy::{NETWORK_SERVER, PRODUCTION, ROWS, Reach, TEST_CLIENT, TEST_CONFINED},
};

const FAR: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 9, 9, 0, 0, 0, 1);
const CONFINED: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 3, 0, 0, 0, 1);
const NEXT: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 4, 0, 0, 0, 1);

/// Roles are authority, so a new one is a decision: this test names each.
#[test]
fn a_production_build_has_one_flow() {
    assert_eq!(PRODUCTION, [NETWORK_SERVER]);
    assert_eq!((NETWORK_SERVER.role, NETWORK_SERVER.port), (1, 51515));
    assert_eq!(NETWORK_SERVER.reach, Reach::Unicast);
    assert_eq!(ROWS, [NETWORK_SERVER, TEST_CLIENT, TEST_CONFINED]);
}

#[test]
fn roles_and_ports_are_used_once() {
    let roles: BTreeSet<_> = ROWS.iter().map(|r| r.role).collect();
    let ports: BTreeSet<_> = ROWS.iter().map(|r| r.port).collect();
    assert_eq!((roles.len(), ports.len()), (ROWS.len(), ROWS.len()));
    // 0 isn't a role that somebody chose, and the ports are private ones.
    assert!(!roles.contains(&0));
    assert!(ports.iter().all(|p| *p >= 49152));
}

#[test]
fn only_a_known_role_opens_a_flow() {
    let mut flows = Flows::new();
    for role in [None, Some(0), Some(4), Some(u32::MAX)] {
        assert_eq!(flows.open(role, 'a'), None, "{role:?}");
    }
    assert_eq!(flows.held().count(), 0);
    let opened = flows.open(Some(1), 'a').expect("the network server's");
    assert_eq!((opened.row, opened.before), (&NETWORK_SERVER, None));
    assert_eq!(flows.of('a'), Some(&NETWORK_SERVER));
    assert_eq!(flows.of('b'), None);
}

#[test]
fn the_latest_open_has_the_flow() {
    let mut flows = Flows::new();
    flows.open(Some(1), 'a');
    flows.open(Some(2), 't');
    // The network server was started again.
    assert_eq!(flows.open(Some(1), 'b').and_then(|o| o.before), Some('a'));
    assert_eq!(flows.of('a'), None);
    assert_eq!(flows.receiver(51515, &FAR, 7), Some('b'));
    // The end of the old session takes nothing from the new one.
    assert_eq!(flows.close('a'), None);
    assert_eq!(flows.of('b'), Some(&NETWORK_SERVER));
    // A session may open its own flow again.
    assert_eq!(flows.open(Some(1), 'b').and_then(|o| o.before), Some('b'));
    // Another flow never noticed.
    assert_eq!(flows.of('t'), Some(&TEST_CLIENT));
    assert_eq!(flows.close('b'), Some(&NETWORK_SERVER));
    assert_eq!(flows.receiver(51515, &FAR, 7), None);
    assert_eq!(flows.receiver(51516, &FAR, 7), Some('t'));
}

#[test]
fn a_datagram_goes_to_its_port_only() {
    let mut flows = Flows::new();
    flows.open(Some(1), 'a');
    flows.open(Some(3), 'c');
    assert_eq!(flows.receiver(51515, &FAR, 443), Some('a'));
    for port in [0, 1, 51514, 51516, 51518, u16::MAX] {
        assert_eq!(flows.receiver(port, &FAR, 443), None, "{port}");
    }
    // The confined client hears from its prefix alone.
    assert_eq!(flows.receiver(51517, &CONFINED, 443), Some('c'));
    assert_eq!(flows.receiver(51517, &FAR, 443), None);
    assert_eq!(flows.receiver(51517, &NEXT, 443), None);
}

#[test]
fn a_row_says_whom_it_may_talk_to() {
    assert!(NETWORK_SERVER.allows(&FAR, 1));
    assert!(NETWORK_SERVER.allows(&"fe80::1".parse().unwrap(), u16::MAX));
    assert!(TEST_CONFINED.allows(&CONFINED, 1));
    assert!(!TEST_CONFINED.allows(&NEXT, 1));
    assert!(!TEST_CONFINED.allows(&FAR, 1));
    for row in &ROWS {
        assert!(!row.allows(&CONFINED, 0), "port 0");
        for ip in ["::", "::1", "ff02::1", "ff0e::1", "::ffff:192.0.2.1"] {
            assert!(!row.allows(&ip.parse().unwrap(), 1), "{ip}");
        }
    }
}
