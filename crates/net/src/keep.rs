// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The interface identifiers of the node's own addresses (RFC 7217), the
//! name that it gives itself to a DHCPv6 server (RFC 9915, section 11), and
//! what a server keeps so that its next run makes the same ones.
//!
//! An identifier is a hash of a secret, the network's prefix and a count of
//! collisions. So one network always gives a node one address, and another
//! network gives it one that nobody can link to the first. The name is made
//! in the same way, of the secret and the network.
//!
//! The secret, the counts and the network of the last name lie in a page
//! that outlives a run of the server. The name itself doesn't: it is always
//! worked out again. They last until the node starts again, since nothing
//! stores them yet (C25).

use core::net::Ipv6Addr;

use aspis_crypto::hash::Sha3_256;

use crate::{
    addr::{Mac, Prefix},
    dhcp::message::ClientId,
};

/// How many prefixes' counts are kept.
pub const COUNTS: usize = 8;

/// The octets of a record: the version, the secret, the counts, the network
/// and the checksum.
pub const KEEP_OCTETS: usize = CHECKED + 32;

/// The octets that the checksum covers.
const CHECKED: usize = 4 + 32 + COUNTS * COUNT + NETWORK;
/// The octets of one count: the upper half of its prefix, and the count.
const COUNT: usize = 8 + 4;
/// The octets of a network: its kind and what stands for it.
const NETWORK: usize = 1 + 8;
/// Version 1 had no network. No release used it, so it isn't read.
const VERSION: u32 = 2;

/// The labels keep the three hashes apart, and from every other hash that a
/// node makes.
const IDENTIFIER: &[u8] = b"aspis-net interface identifier 1";
const DHCP: &[u8] = b"aspis-net dhcp identifier 1";
const CHECKSUM: &[u8] = b"aspis-net keep page 2";
/// The number of the network card. A node has one.
const CARD: u32 = 0;

/// The start of a name for DHCPv6 (RFC 9915, section 11.2): a link address
/// and a time, and Ethernet's number (IANA's hardware types).
const LINK_AND_TIME: [u8; 4] = [0, 1, 0, 1];
/// 2025-01-01, in seconds since 2000-01-01: 25 years, 7 of them leap years.
const YEAR_2025: u32 = (25 * 365 + 7) * 86_400;
/// How far a name's time can be after that: 2^25 seconds, a year and 23 days.
const TIME_BITS: u32 = 25;
/// The two lowest bits of an Ethernet address's first octet (RFC 9542,
/// section 2.1): a group's, and one that isn't its maker's.
const GROUP_BIT: u8 = 1;
const LOCAL_BIT: u8 = 2;

/// A network that a name for DHCPv6 is made for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Network {
    /// The upper 64 bits of a prefix that a router announces there.
    Prefix(u64),
    /// The card of a router there, which announces no prefix.
    Router(Mac),
}

impl Network {
    /// The network of an announced prefix.
    pub const fn of_prefix(prefix: &Prefix) -> Self {
        Self::Prefix(half(prefix))
    }

    /// Its octets in a record and in the hash: the kind, then the prefix, or
    /// the card and two zeros.
    fn octets(self) -> [u8; NETWORK] {
        let (kind, [a, b, c, d, e, f, g, h]) = match self {
            Self::Prefix(half) => (1, half.to_be_bytes()),
            Self::Router(Mac([a, b, c, d, e, f])) => (2, [a, b, c, d, e, f, 0, 0]),
        };
        [kind, a, b, c, d, e, f, g, h]
    }

    /// Reads a record's: all zeros say that there is none. None if it is
    /// neither, so that each network has one form.
    fn read(octets: &[u8; NETWORK]) -> Option<Option<Self>> {
        match *octets {
            [0, 0, 0, 0, 0, 0, 0, 0, 0] => Some(None),
            [1, ref half @ ..] => Some(Some(Self::Prefix(u64::from_be_bytes(*half)))),
            [2, a, b, c, d, e, f, 0, 0] => Some(Some(Self::Router(Mac([a, b, c, d, e, f])))),
            _ => None,
        }
    }
}

/// The secret, the last counts of collisions, and the network of the last
/// name for DHCPv6.
#[derive(Clone, PartialEq, Eq)]
pub struct Keep {
    secret: [u8; 32],
    /// The upper halves of prefixes and their counts, the latest first. A
    /// count of 0 is a free place.
    counts: [(u64, u32); COUNTS],
    network: Option<Network>,
}

/// Without the secret.
impl core::fmt::Debug for Keep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keep")
            .field("counts", &self.counts)
            .field("network", &self.network)
            .finish_non_exhaustive()
    }
}

impl Keep {
    /// A new one, with no collisions and no network. The secret is 32 octets from the
    /// entropy service.
    pub const fn new(secret: [u8; 32]) -> Self {
        Self {
            secret,
            counts: [(0, 0); COUNTS],
            network: None,
        }
    }

    /// Reads a record from the start of a page. None if it isn't one of
    /// this version with a right checksum: the page is new, or a run ended
    /// while it wrote it.
    pub fn read(page: &[u8]) -> Option<Self> {
        let (checked, rest) = page.split_first_chunk::<CHECKED>()?;
        if rest.first_chunk() != Some(&checksum(checked)) {
            return None;
        }
        let (version, rest) = checked.split_first_chunk()?;
        if u32::from_be_bytes(*version) != VERSION {
            return None;
        }
        let (secret, rest) = rest.split_first_chunk()?;
        let mut keep = Self::new(*secret);
        let (counts, network) = rest.split_last_chunk()?;
        keep.network = Network::read(network)?;
        let (counts, _) = counts.as_chunks::<COUNT>();
        for (place, count) in keep.counts.iter_mut().zip(counts) {
            let (prefix, count) = count.split_first_chunk()?;
            *place = (
                u64::from_be_bytes(*prefix),
                u32::from_be_bytes(*count.first_chunk()?),
            );
        }
        Some(keep)
    }

    /// The record's octets.
    pub fn write(&self) -> [u8; KEEP_OCTETS] {
        let mut out = [0; KEEP_OCTETS];
        let (checked, sum) = out.split_at_mut(CHECKED);
        let counts = self.counts.iter().flat_map(|(prefix, count)| {
            let count = count.to_be_bytes();
            prefix.to_be_bytes().into_iter().chain(count)
        });
        let network = self.network.map_or([0; NETWORK], Network::octets);
        let octets = VERSION.to_be_bytes().into_iter();
        let octets = octets.chain(self.secret).chain(counts).chain(network);
        for (place, octet) in checked.iter_mut().zip(octets) {
            *place = octet;
        }
        sum.copy_from_slice(&checksum(checked));
        out
    }

    /// How often an address in the 64-bit prefix `prefix` has collided.
    pub fn count(&self, prefix: &Prefix) -> u32 {
        let half = half(prefix);
        let known = self.counts.iter().find(|(p, n)| *n != 0 && *p == half);
        known.map_or(0, |(_, n)| *n)
    }

    /// Keeps a count. The prefix that collided longest ago makes room.
    pub(crate) fn set_count(&mut self, prefix: &Prefix, count: u32) {
        let half = half(prefix);
        let at = self
            .counts
            .iter()
            .position(|(p, n)| *n != 0 && *p == half)
            .unwrap_or(COUNTS - 1);
        if let Some(until) = self.counts.get_mut(..=at) {
            until.rotate_right(1);
        }
        if let Some(first) = self.counts.first_mut() {
            *first = (half, count);
        }
    }

    /// The network that the last name for DHCPv6 was made for.
    pub const fn network(&self) -> Option<Network> {
        self.network
    }

    /// Keeps the network of a name that is used from now on.
    pub const fn set_network(&mut self, network: Network) {
        self.network = Some(network);
    }

    /// The name that the node gives itself to a DHCPv6 server on `network`:
    /// the same one each time, and one that nobody can link to its name on
    /// another network.
    ///
    /// Its form is that of a link address and a time, as RFC 7844, section
    /// 4.3 asks of a client that keeps its card's address. Both are made up:
    /// of the hash, 25 bits give the time and 48 the address. The address
    /// says that no maker gave it to a card (the local bit), and it is no
    /// group's.
    pub fn client_id(&self, network: Network) -> ClientId {
        let mut hash = Sha3_256::new();
        hash.update(DHCP);
        hash.update(&self.secret);
        hash.update(&network.octets());
        let [t0, t1, t2, t3, first, b, c, d, e, f, ..] = hash.finalize();
        let after = u32::from_be_bytes([t0, t1, t2, t3]) % (1 << TIME_BITS);
        let [t0, t1, t2, t3] = (YEAR_2025 + after).to_be_bytes();
        let first = first & !GROUP_BIT | LOCAL_BIT;
        let [k0, k1, h0, h1] = LINK_AND_TIME;
        ClientId([k0, k1, h0, h1, t0, t1, t2, t3, first, b, c, d, e, f])
    }

    /// The address in the 64-bit prefix `prefix` after `count` collisions
    /// or, if its identifier is reserved, after the next count that has a
    /// free one. Gives that count too.
    pub fn address(&self, prefix: &Prefix, count: u32) -> (Ipv6Addr, u32) {
        let mut at = (self.identifier(prefix, count), count);
        // One identifier in 2^39 is reserved, so a second turn is already
        // unlikely.
        for _ in 0..8 {
            if !is_reserved(at.0) {
                break;
            }
            let count = at.1.wrapping_add(1);
            at = (self.identifier(prefix, count), count);
        }
        let bits = prefix.address().to_bits() | u128::from(at.0);
        (Ipv6Addr::from_bits(bits), at.1)
    }

    /// The low 64 bits of the hash (RFC 7217, section 5). Every part has a
    /// fixed length.
    fn identifier(&self, prefix: &Prefix, count: u32) -> u64 {
        let mut hash = Sha3_256::new();
        hash.update(IDENTIFIER);
        hash.update(&self.secret);
        hash.update(&half(prefix).to_be_bytes());
        hash.update(&CARD.to_be_bytes());
        hash.update(&count.to_be_bytes());
        let hash = hash.finalize();
        hash.last_chunk().map_or(0, |low| u64::from_be_bytes(*low))
    }
}

const fn half(prefix: &Prefix) -> u64 {
    (prefix.address().to_bits() >> 64) as u64
}

fn checksum(checked: &[u8]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(CHECKSUM);
    hash.update(checked);
    hash.finalize()
}

/// Whether an interface identifier is one that no node may give itself
/// (RFC 5453, and IANA's list of reserved identifiers): that of any router,
/// those of IANA's own Ethernet block, and those of the anycast addresses.
pub const fn is_reserved(identifier: u64) -> bool {
    matches!(
        identifier,
        0 | 0x0200_5eff_fe00_0000..=0x0200_5eff_feff_ffff
            | 0xfdff_ffff_ffff_ff80..=0xfdff_ffff_ffff_ffff
    )
}
