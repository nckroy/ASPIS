// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The interface identifiers of the node's own addresses (RFC 7217), and
//! what a server keeps so that its next run makes the same ones.
//!
//! An identifier is a hash of a secret, the network's prefix and a count of
//! collisions. So one network always gives a node one address, and another
//! network gives it one that nobody can link to the first. The secret and
//! the counts lie in a page that outlives a run of the server. They last
//! until the node starts again, since nothing stores them yet (C25).

use core::net::Ipv6Addr;

use aspis_crypto::hash::Sha3_256;

use crate::addr::Prefix;

/// How many prefixes' counts are kept.
pub const COUNTS: usize = 8;

/// The octets of a record: the version, the secret, the counts and the
/// checksum.
pub const KEEP_OCTETS: usize = CHECKED + 32;

/// The octets that the checksum covers.
const CHECKED: usize = 4 + 32 + COUNTS * COUNT;
/// The octets of one count: the upper half of its prefix, and the count.
const COUNT: usize = 8 + 4;
const VERSION: u32 = 1;

/// The labels keep the two hashes apart, and from every other hash that a
/// node makes.
const IDENTIFIER: &[u8] = b"aspis-net interface identifier 1";
const CHECKSUM: &[u8] = b"aspis-net keep page 1";
/// The number of the network card. A node has one.
const CARD: u32 = 0;

/// The secret and the last counts of collisions.
#[derive(Clone, PartialEq, Eq)]
pub struct Keep {
    secret: [u8; 32],
    /// The upper halves of prefixes and their counts, the latest first. A
    /// count of 0 is a free place.
    counts: [(u64, u32); COUNTS],
}

/// Without the secret.
impl core::fmt::Debug for Keep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keep")
            .field("counts", &self.counts)
            .finish_non_exhaustive()
    }
}

impl Keep {
    /// A new one, with no collisions. The secret is 32 octets from the
    /// entropy service.
    pub const fn new(secret: [u8; 32]) -> Self {
        Self {
            secret,
            counts: [(0, 0); COUNTS],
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
        let (counts, _) = rest.as_chunks::<COUNT>();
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
        let octets = VERSION.to_be_bytes().into_iter();
        for (place, octet) in checked
            .iter_mut()
            .zip(octets.chain(self.secret).chain(counts))
        {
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

fn half(prefix: &Prefix) -> u64 {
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
