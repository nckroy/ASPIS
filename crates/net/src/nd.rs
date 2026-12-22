// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The options of neighbor discovery's messages (RFC 4861, section 4.6).
//!
//! A list of options is refused as a whole if one has length 0 or doesn't
//! end within the message, or if there are more than [`OPTIONS_MAX`]. An
//! option that is wrong in itself, such as a prefix of 129 bits, is skipped
//! as [`NdOption::Malformed`], and the others count. So one bad option in a
//! router's announcement doesn't cost the node its network.

use core::net::Ipv6Addr;

use crate::{
    Dropped,
    addr::{Mac, Prefix},
    octets::{array, ip_at, u8_at, u32_at},
};

/// Most options in one message.
pub const OPTIONS_MAX: usize = 32;

pub(crate) const SOURCE_LINK: u8 = 1;
pub(crate) const TARGET_LINK: u8 = 2;
const PREFIX: u8 = 3;
const MTU: u8 = 5;
/// RFC 3971, section 5.3.2. RFC 7527 puts it into probes for duplicates.
pub(crate) const NONCE: u8 = 14;
/// RFC 8106, section 5.1.
const DNS: u8 = 25;

/// A prefix that a router announces (RFC 4861, section 4.6.2).
///
/// The flags R (RFC 6275) and P (RFC 9762) are ignored. P asks a node to
/// prefer a prefix of its own from DHCPv6, and binds only nodes that can do
/// so.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PrefixInfo {
    /// The prefix. A router may announce any: a group's and a link-local
    /// one too, which a node ignores.
    pub prefix: Prefix,
    /// The L flag: its addresses are on this link.
    pub on_link: bool,
    /// The A flag: a node may make itself an address in it.
    pub autonomous: bool,
    /// How long it is valid, in seconds. All ones mean for ever.
    pub valid: u32,
    /// How long addresses in it are preferred, in seconds. All ones mean
    /// for ever.
    pub preferred: u32,
}

/// DNS servers that a router announces (RFC 8106, section 5.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DnsServers<'a> {
    /// How long they may be used, in seconds. Zero means no longer.
    pub lifetime: u32,
    servers: &'a [u8],
}

impl DnsServers<'_> {
    /// The servers, at least one.
    pub fn iter(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        let (servers, _) = self.servers.as_chunks::<16>();
        servers.iter().copied().map(Ipv6Addr::from)
    }
}

/// One option.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NdOption<'a> {
    /// The sender's hardware address.
    SourceLink(Mac),
    /// The target's hardware address.
    TargetLink(Mac),
    /// A prefix.
    Prefix(PrefixInfo),
    /// The link's MTU.
    Mtu(u32),
    /// A nonce, of 6 octets or more.
    Nonce(&'a [u8]),
    /// DNS servers.
    Dns(DnsServers<'a>),
    /// An option of a known kind with a length that it can't have, or a
    /// prefix longer than 128 bits.
    Malformed(u8),
    /// An option of another kind.
    Other(u8),
}

/// A message's options, whose lengths were checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Options<'a> {
    rest: &'a [u8],
}

impl<'a> Options<'a> {
    /// Checks the lengths of all options in `octets`, which end with the
    /// packet.
    pub fn new(octets: &'a [u8]) -> Result<Self, Dropped> {
        let mut rest = octets;
        for _ in 0..OPTIONS_MAX {
            if rest.is_empty() {
                return Ok(Self { rest: octets });
            }
            let units = u8_at(rest, 1).ok_or(Dropped::NdOptionCut)?;
            if units == 0 {
                return Err(Dropped::NdOptionZero);
            }
            rest = rest
                .get(8 * usize::from(units)..)
                .ok_or(Dropped::NdOptionCut)?;
        }
        if rest.is_empty() {
            Ok(Self { rest: octets })
        } else {
            Err(Dropped::NdOptionCount)
        }
    }

    /// How many are malformed, and were skipped.
    pub fn malformed(self) -> usize {
        self.filter(|o| matches!(o, NdOption::Malformed(_))).count()
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = NdOption<'a>;

    fn next(&mut self) -> Option<NdOption<'a>> {
        let kind = u8_at(self.rest, 0)?;
        let units = u8_at(self.rest, 1)?;
        let (option, rest) = self.rest.split_at_checked(8 * usize::from(units))?;
        if units == 0 {
            return None;
        }
        self.rest = rest;
        Some(read(kind, units, option).unwrap_or(NdOption::Malformed(kind)))
    }
}

/// Reads one option of `units` times 8 octets. None if it is malformed.
fn read(kind: u8, units: u8, option: &[u8]) -> Option<NdOption<'_>> {
    // An Ethernet address fills the 6 octets of a single unit (RFC 2464,
    // section 6).
    let link = || (units == 1).then(|| array(option, 2).map(Mac)).flatten();
    Some(match kind {
        SOURCE_LINK => NdOption::SourceLink(link()?),
        TARGET_LINK => NdOption::TargetLink(link()?),
        PREFIX if units == 4 => {
            let flags = u8_at(option, 3)?;
            NdOption::Prefix(PrefixInfo {
                prefix: Prefix::new(ip_at(option, 16)?, u8_at(option, 2)?)?,
                on_link: flags & 0x80 != 0,
                autonomous: flags & 0x40 != 0,
                valid: u32_at(option, 4)?,
                preferred: u32_at(option, 8)?,
            })
        }
        MTU if units == 1 => NdOption::Mtu(u32_at(option, 4)?),
        NONCE => NdOption::Nonce(option.get(2..)?),
        // One unit of header, and two for each server.
        DNS if units >= 3 && units % 2 == 1 => NdOption::Dns(DnsServers {
            lifetime: u32_at(option, 4)?,
            servers: option.get(8..)?,
        }),
        PREFIX | MTU | DNS => return None,
        _ => NdOption::Other(kind),
    })
}
