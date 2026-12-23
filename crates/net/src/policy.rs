// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who may send and receive datagrams, and with whom: a fixed table.
//!
//! A client's grant carries a role, which its session keeps. The role picks
//! a row, and the row is the client's **flow**: UDP datagrams or TCP
//! segments, one local port, and the remote addresses and ports that it may
//! use. The root server gives a grant its role from the same constants.
//!
//! **A flow may be for strangers:** servers outside the realm, whose
//! addresses come from somebody that nobody has checked. Such a flow has a
//! random port, reaches nobody on the node's own links but the name servers,
//! and takes nothing that the nodes of the realm need
//! ([`stack`](crate::stack)).
//!
//! The table is code and not a setting, because a kernel argument can
//! replace any setting, and a kernel argument never grants authority
//! (ADR 0073, rule 10).

use core::{net::Ipv6Addr, ops::RangeInclusive};

use crate::addr::{Prefix, is_node};

/// The remote addresses that a flow may use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reach {
    /// Any unicast address.
    Unicast,
    /// The unicast addresses of one prefix.
    Within(Prefix),
}

/// What a flow carries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// UDP datagrams.
    Datagrams,
    /// TCP segments. The client speaks TCP, and keeps its connection's state.
    Segments,
}

/// A flow: a row of the table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Row {
    /// The role of the grant that opens it.
    pub role: u32,
    /// What it carries.
    pub kind: Kind,
    /// Its local port. 0: each time that it is opened it gets a random one
    /// ([`Flows::open_random`](crate::flows::Flows::open_random)).
    pub port: u16,
    /// Whom it may talk to.
    pub reach: Reach,
    /// The one port there that it may talk to, or any.
    pub remote_port: Option<u16>,
    /// It is for servers outside the realm (module docs).
    pub stranger: bool,
}

impl Row {
    /// Whether it gets a random port.
    pub const fn is_random(&self) -> bool {
        self.port == 0
    }

    /// Whether the flow may send to this address and port, and hear from
    /// it. Port 0 is never allowed: a datagram from it can't be answered,
    /// and nothing listens there.
    pub const fn allows(&self, remote: &Ipv6Addr, port: u16) -> bool {
        port != 0
            && match self.remote_port {
                None => true,
                Some(only) => port == only,
            }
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
    kind: Kind::Datagrams,
    port: 51515,
    reach: Reach::Unicast,
    remote_port: None,
    stranger: false,
};

/// A test's client, with the network server's reach.
#[cfg(feature = "test-flows")]
pub const TEST_CLIENT: Row = Row {
    role: 2,
    kind: Kind::Datagrams,
    port: 51516,
    reach: Reach::Unicast,
    remote_port: None,
    stranger: false,
};

/// A test's client that may talk to one prefix only.
#[cfg(feature = "test-flows")]
pub const TEST_CONFINED: Row = Row {
    role: 3,
    kind: Kind::Datagrams,
    port: 51517,
    reach: Reach::Within(Prefix::slash_64(&Ipv6Addr::new(
        0x2001, 0xdb8, 0xc75, 3, 0, 0, 0, 0,
    ))),
    remote_port: None,
    stranger: false,
};

/// The questions of `network-time`, which asks public servers for the time
/// (C34c), over UDP: to name servers, and to a time server, which may name any
/// port for its answers.
#[cfg(feature = "time-flows")]
pub const TIME_DATAGRAMS: Row = Row {
    role: 4,
    kind: Kind::Datagrams,
    port: 0,
    reach: Reach::Unicast,
    remote_port: None,
    stranger: true,
};

/// Its TCP, to the port for the agreement on keys (RFC 8915, section 7.1).
#[cfg(feature = "time-flows")]
pub const TIME_SEGMENTS: Row = Row {
    role: 5,
    kind: Kind::Segments,
    port: 0,
    reach: Reach::Unicast,
    remote_port: Some(4460),
    stranger: true,
};

/// The rows of a production build.
#[cfg(not(feature = "time-flows"))]
pub const PRODUCTION: [Row; 1] = [NETWORK_SERVER];
/// The rows of a production build whose node asks public servers for the
/// time.
#[cfg(feature = "time-flows")]
pub const PRODUCTION: [Row; 3] = [NETWORK_SERVER, TIME_DATAGRAMS, TIME_SEGMENTS];

/// What a program with the tests' rows holds, and says at its start. `cargo
/// xtask check-production` looks for it, and no production image has it.
#[cfg(feature = "test-flows")]
pub const TEST_FLOWS: Option<&str> = Some("ASPIS-TEST-FLOWS");
/// None: this build has no row for tests.
#[cfg(not(feature = "test-flows"))]
pub const TEST_FLOWS: Option<&str> = None;

/// Every row of this build. Only a test build has more than
/// [`PRODUCTION`]'s.
#[cfg(not(feature = "test-flows"))]
pub const ROWS: [Row; PRODUCTION.len()] = PRODUCTION;
/// Every row of this build: [`PRODUCTION`]'s, and the tests'.
#[cfg(all(feature = "test-flows", not(feature = "time-flows")))]
pub const ROWS: [Row; 3] = [NETWORK_SERVER, TEST_CLIENT, TEST_CONFINED];
/// Every row of this build: [`PRODUCTION`]'s, and the tests'.
#[cfg(all(feature = "test-flows", feature = "time-flows"))]
pub const ROWS: [Row; 5] = [
    NETWORK_SERVER,
    TEST_CLIENT,
    TEST_CONFINED,
    TIME_DATAGRAMS,
    TIME_SEGMENTS,
];

/// The row of a role.
pub fn row(role: u32) -> Option<&'static Row> {
    const { &ROWS }.iter().find(|row| row.role == role)
}

/// The ports that a random one comes from: those that nobody registers (RFC
/// 6335, section 6).
pub const RANDOM_PORTS: RangeInclusive<u16> = 49_152..=65_535;
