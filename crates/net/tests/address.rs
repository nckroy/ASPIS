// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Addresses, groups and prefixes.

use core::net::Ipv6Addr;

use aspis_net::{
    Mac, Prefix,
    addr::{ALL_NODES, is_node, is_solicited_node, solicited_node},
};

fn ip(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

/// RFC 4291, section 2.7.1 gives this pair, and RFC 2464, section 7 the
/// Ethernet address.
#[test]
fn groups_are_the_rfcs() {
    let group = solicited_node(&ip("4037::01:800:200e:8c6c"));
    assert_eq!(group, ip("ff02::1:ff0e:8c6c"));
    assert_eq!(
        Mac::of_group(&group),
        Mac([0x33, 0x33, 0xff, 0x0e, 0x8c, 0x6c])
    );
    assert!(is_solicited_node(&group));
    assert!(!is_solicited_node(&ALL_NODES));
}

#[test]
fn only_a_node_has_a_nodes_address() {
    for text in ["fe80::1", "2001:db8::1", "fd00::1"] {
        assert!(is_node(&ip(text)), "{text}");
    }
    for text in ["::", "::1", "ff02::1", "::ffff:192.0.2.1"] {
        assert!(!is_node(&ip(text)), "{text}");
    }
    assert!(Mac([2, 0, 0, 0, 0, 1]).is_card());
    assert!(!Mac([0; 6]).is_card());
    assert!(!Mac([0xff; 6]).is_card());
}

/// All 256 lengths: 129 and up are none, and the others hold exactly the
/// addresses that share their first bits.
#[test]
fn every_prefix_length() {
    let address = ip("2001:db8:a5a5:5a5a:c3c3:3c3c:9696:6969");
    for length in 0..=255u8 {
        let Some(prefix) = Prefix::new(address, length) else {
            assert!(length > 128, "{length}");
            continue;
        };
        assert!(length <= 128, "{length}");
        assert_eq!(prefix.length(), length);
        assert!(prefix.contains(&address));
        assert!(prefix.contains(prefix.address()));
        for bit in 0..128u32 {
            let other = Ipv6Addr::from_bits(address.to_bits() ^ 1 << (127 - bit));
            assert_eq!(
                prefix.contains(&other),
                bit >= u32::from(length),
                "{length} {bit}"
            );
        }
    }
}
