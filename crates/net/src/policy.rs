// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who may send and receive datagrams, and with whom: a fixed table.
//!
//! A client's grant carries a role, which its session keeps. The role picks
//! a row, and the row is the client's **flow**: one local port, and the
//! remote addresses that it may use. The root server gives a grant its role
//! from the same constants.
//!
//! The table is code and not a setting, because a kernel argument can
//! replace any setting, and a kernel argument never grants authority
//! (ADR 0073, rule 10).

use core::net::Ipv6Addr;

use crate::addr::{Prefix, is_node};

/// The remote addresses that a flow may use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reach {
    /// Any unicast address.
    Unicast,
    /// The unicast addresses of one prefix.
    Within(Prefix),
}

/// A flow: a row of the table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Row {
    /// The role of the grant that opens it.
    pub role: u32,
    /// Its local UDP port.
    pub port: u16,
    /// Whom it may talk to.
    pub reach: Reach,
}

impl Row {
    /// Whether the flow may send to this address and port, and hear from
    /// it. Port 0 is never allowed: a datagram from it can't be answered,
    /// and nothing listens there.
    pub const fn allows(&self, remote: &Ipv6Addr, port: u16) -> bool {
        port != 0
            && is_node(remote)
            && match self.reach {
                Reach::Unicast => true,
                Reach::Within(prefix) => prefix.contains(remote),
            }
    }
}

/// The node's network server, for QUIC (C29). 51515 stands in for a port
/// that C29 chooses. It is from the range that nobody registers (RFC 6335,
/// section 6).
pub const NETWORK_SERVER: Row = Row {
    role: 1,
    port: 51515,
    reach: Reach::Unicast,
};

/// A test's client, with the network server's reach.
#[cfg(feature = "test-flows")]
pub const TEST_CLIENT: Row = Row {
    role: 2,
    port: 51516,
    reach: Reach::Unicast,
};

/// A test's client that may talk to one prefix only.
#[cfg(feature = "test-flows")]
pub const TEST_CONFINED: Row = Row {
    role: 3,
    port: 51517,
    reach: Reach::Within(Prefix::slash_64(&Ipv6Addr::new(
        0x2001, 0xdb8, 0xc75, 3, 0, 0, 0, 0,
    ))),
};

/// The rows of a production build.
pub const PRODUCTION: [Row; 1] = [NETWORK_SERVER];

/// Every row of this build. Only a test build has more than
/// [`PRODUCTION`]'s.
#[cfg(not(feature = "test-flows"))]
pub const ROWS: [Row; 1] = PRODUCTION;
/// Every row of this build: [`PRODUCTION`]'s, and the tests'.
#[cfg(feature = "test-flows")]
pub const ROWS: [Row; 3] = [NETWORK_SERVER, TEST_CLIENT, TEST_CONFINED];
