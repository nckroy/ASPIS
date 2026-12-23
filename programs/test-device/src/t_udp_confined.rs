// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client of the IP server that may talk to 2001:db8:c75:3::/64 alone
//! (C75). It can't send to the host, which its neighbor `t-udp` talks to.

use core::net::Ipv6Addr;

use aspis_driver::{Process, say, stay};
use aspis_interfaces::aspis::net::udp::v1::types::SendResult;
use aspis_session::Binder;

use crate::disk::until;
use crate::t_udp::HOST;
use crate::udp::Udp;

/// A node in its prefix. On QEMU's user network nobody has it.
const INSIDE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 3, 0, 0, 0, 1);
/// The discard port (RFC 863).
const PORT: u16 = 9;

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let mut b = Binder::new(p.caller, p.named("udp"));
    let mut u = until("the IP server", || Udp::bind(&mut b));
    let there = Udp::room(p);
    assert_eq!(u.open(there), Ok(()));
    assert_eq!(u.port(), 51517);
    assert!(u.until("an address", |n| n.address).is_ok());
    let outside = u.send(HOST, PORT, b"outside");
    assert_eq!(outside, Ok(SendResult::NOT_ALLOWED));
    // Its slot stayed this client's.
    let inside = u.send(INSIDE, PORT, b"inside");
    assert!(
        matches!(inside, Ok(r) if r != SendResult::NOT_ALLOWED),
        "{inside:?}"
    );
    say!(p, "{HOST} is refused, and {INSIDE} isn't");
    stay()
}
