// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Name`], a host's name in lower case, and [`reaches`], which addresses
//! are asked.

use core::net::Ipv6Addr;

use aspis_public_cert::is_server_name;

/// The longest name, in octets.
pub const MAX_NAME: usize = 253;

/// A host's name: what `aspis_public_cert::is_server_name` accepts, of
/// [`MAX_NAME`] octets at most.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name {
    octets: [u8; MAX_NAME],
    len: usize,
}

impl Name {
    /// The name in lower case, without the dot at its end that says that it
    /// is whole. None if it is no host's name.
    pub fn new(name: &[u8]) -> Option<Name> {
        let name = name.strip_suffix(b".").unwrap_or(name);
        let mut octets = [0; MAX_NAME];
        let to = octets.get_mut(..name.len())?;
        to.copy_from_slice(name);
        to.make_ascii_lowercase();
        let name = Name {
            octets,
            len: name.len(),
        };
        is_server_name(name.as_str()).then_some(name)
    }

    pub fn as_str(&self) -> &str {
        let octets = self.octets.get(..self.len).unwrap_or_default();
        core::str::from_utf8(octets).unwrap_or_default()
    }
}

impl core::fmt::Debug for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether an address may be asked: a global one (`2000::/3`), or one that a
/// network translates to IPv4 (`64:ff9b::/96`, RFC 6052). That keeps out
/// link-local, unique local, multicast and mapped addresses.
///
/// **It doesn't keep a name server that lies from naming a neighbor.** Hosts
/// on the node's own links have global addresses as a rule, and nothing here
/// knows which those are. What such a name server gains is a connection to
/// one port of that machine, and nothing that it can read.
pub fn reaches(address: &Ipv6Addr) -> bool {
    let [a, b, c, d, e, f, ..] = address.segments();
    a & 0xe000 == 0x2000 || [a, b, c, d, e, f] == [0x64, 0xff9b, 0, 0, 0, 0]
}
