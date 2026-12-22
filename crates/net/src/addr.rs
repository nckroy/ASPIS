// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Ethernet and IPv6 addresses.

use core::net::Ipv6Addr;

/// Every node on the link (RFC 4291, section 2.7.1).
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
/// Every router on the link (RFC 4291, section 2.7.1).
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
/// Every router that listens to multicast reports (RFC 9777, section
/// 5.2.15).
pub const REPORT_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16);

/// An Ethernet address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// Where frames for a multicast group go (RFC 2464, section 7).
    pub const fn of_group(group: &Ipv6Addr) -> Self {
        let [.., a, b, c, d] = group.octets();
        Self([0x33, 0x33, a, b, c, d])
    }

    /// Whether it is one card's: not a group's, and not all zeros.
    pub const fn is_card(&self) -> bool {
        let [first, b, c, d, e, f] = self.0;
        first & 1 == 0 && (first | b | c | d | e | f) != 0
    }
}

/// The group that hears solicitations for `address` (RFC 4291, section
/// 2.7.1).
pub const fn solicited_node(address: &Ipv6Addr) -> Ipv6Addr {
    let [.., a, b, c] = address.octets();
    Ipv6Addr::from_octets([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, a, b, c])
}

/// Whether `address` is some group that [`solicited_node`] gives.
pub const fn is_solicited_node(address: &Ipv6Addr) -> bool {
    matches!(
        address.octets(),
        [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, _, _, _]
    )
}

/// Whether a node on a network can have the address, so that a packet can
/// come from it and go to it: not a group, `::`, `::1` or an IPv4 address
/// in IPv6's form.
pub const fn is_node(address: &Ipv6Addr) -> bool {
    !address.is_multicast()
        && !address.is_unspecified()
        && !address.is_loopback()
        && address.to_ipv4_mapped().is_none()
}

/// The addresses that start with the same bits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Prefix {
    address: Ipv6Addr,
    length: u8,
}

impl Prefix {
    /// The first `length` bits of `address`. The other bits are dropped.
    /// None if `length` is over 128.
    pub const fn new(address: Ipv6Addr, length: u8) -> Option<Self> {
        if length > 128 {
            return None;
        }
        let address = Ipv6Addr::from_bits(address.to_bits() & mask(length));
        Some(Self { address, length })
    }

    /// The 64-bit prefix that holds `address`.
    pub const fn slash_64(address: &Ipv6Addr) -> Self {
        Self {
            address: Ipv6Addr::from_bits(address.to_bits() & mask(64)),
            length: 64,
        }
    }

    /// The first address in it.
    pub const fn address(&self) -> &Ipv6Addr {
        &self.address
    }

    /// Its length in bits, at most 128.
    pub const fn length(&self) -> u8 {
        self.length
    }

    /// Whether `address` is in it.
    pub const fn contains(&self, address: &Ipv6Addr) -> bool {
        address.to_bits() & mask(self.length) == self.address.to_bits()
    }
}

/// `length` ones, then zeros.
const fn mask(length: u8) -> u128 {
    match u128::MAX.checked_shr(length as u32) {
        Some(rest) => !rest,
        None => u128::MAX,
    }
}
