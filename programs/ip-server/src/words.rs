// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the log says of the network. These are addresses, reasons and
//! counts, and never text that a router or another node sent.

use core::fmt::{self, Display, Formatter};

use aspis_net::Mac;
use aspis_net::addresses::FAILED_FOR;
use aspis_net::dhcp::NoLease;
use aspis_net::stack::Line;

/// A line of the stack's.
pub struct Words<'a>(pub &'a Line);

/// A card's address, in the usual form.
struct Card<'a>(&'a Mac);

impl Display for Card<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl Display for Words<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.0 {
            Line::LinkUp(mac) => write!(f, "the link is up, with the card {}", Card(mac)),
            Line::LinkDown => f.write_str("the link is down"),
            Line::LinkUnfit(most) => write!(
                f,
                "the link can't carry IPv6: its longest frame is {most} octets, or its card has no address"
            ),
            Line::GatewayElsewhere(ip) => write!(
                f,
                "the gateway {ip} is ignored: it is neither link-local nor in the prefix of the address that is set"
            ),
            Line::Assigned(ip) => write!(f, "has the address {ip}"),
            Line::Collision(ip, mac) => {
                write!(f, "another node has the address {ip}: {}", Card(mac))
            }
            Line::Defended(ip, mac) => write!(
                f,
                "another node says that it has our address {ip}: {}. It was told that we have it",
                Card(mac)
            ),
            Line::Failed(ip) => write!(
                f,
                "gives the address {ip} up for {} minutes",
                FAILED_FOR / 60
            ),
            Line::Router(ip) => write!(f, "the router {ip} is new"),
            Line::RouterGone(ip) => write!(f, "the router {ip} is gone"),
            Line::RouterRefused(ip) => write!(f, "no room for the router {ip}"),
            Line::Managed(router, NoLease::Silent) => write!(
                f,
                "the router {router} says that addresses come from DHCPv6, and no server answers"
            ),
            Line::Managed(router, NoLease::Refused(server)) => write!(
                f,
                "the router {router} says that addresses come from DHCPv6, and the server {server} gives none that is of use"
            ),
            Line::Leased(ip, server) => {
                write!(f, "the DHCPv6 server {server} gives the address {ip}")
            }
            Line::LeaseOver(ip) => write!(f, "the address {ip} from DHCPv6 has ended"),
        }
    }
}
