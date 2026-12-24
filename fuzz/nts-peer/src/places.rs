// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where the name server and the time servers of the boot tests are. The
//! link peer of `xtask` has this file too, and passes on what is for these
//! places and for no other.
//!
//! The prefix is for examples (RFC 3849), so none of them is on the internet.

use std::net::Ipv6Addr;

/// The name server, which the router announces.
pub const RESOLVER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53);

/// How many time servers there are.
const SERVERS: u16 = 5;

/// The time server with this place in the list.
pub fn address(server: u16) -> Ipv6Addr {
    assert!(server < SERVERS);
    Ipv6Addr::new(0x2001, 0xdb8, 0x100 + server, 0, 0, 0, 0, 1)
}

/// Whether somebody is there.
pub fn is_place(ip: Ipv6Addr) -> bool {
    ip == RESOLVER || (0..SERVERS).any(|n| address(n) == ip)
}

/// What begins the message that has the servers play another scene: its name
/// follows. No packet begins with it, since a packet's version is there.
pub const SCENE: u8 = 0;

/// The longest packet between the two programs, which have a length of two
/// octets before each: what fits into a frame.
pub const PACKET_MAX: usize = 1_500;
