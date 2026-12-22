// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Pointers, which check the block they name (ADR 0077, rule 5).
//!
//! | Octets | Field |
//! |---|---|
//! | 0–7 | the block's address, u64 |
//! | 8–15 | its birth: the generation it was written in, u64, at least 1 |
//! | 16–47 | its checksum, SHA3-256 |
//!
//! A tree node's checksum is over its 4,096 octets, which say what volume,
//! address, generation and level they are of. A page has no room to say
//! so, and its checksum is over all of this:
//!
//! | Octets | What |
//! |---|---|
//! | 16 | `aspis-store-data` |
//! | 16 | the volume's UUID |
//! | 32 | the object's ID |
//! | 8 | the page's offset, u64 |
//! | 8 | the birth, u64 |
//! | 4,096 | the page |

use aspis_crypto::hash::Sha3_256;
use aspis_object_id::{ObjectId, Uuid};

use super::{
    Refusal, Volume, is_data_address,
    octets::{array, put, u64_at},
};
use crate::BLOCK_SIZE;

/// What starts the input of a page's checksum.
const DATA_DOMAIN: &[u8; 16] = b"aspis-store-data";

/// A pointer to a block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pointer {
    /// The block's address.
    pub address: u64,
    /// The generation it was written in.
    pub birth: u64,
    /// Its checksum.
    pub checksum: [u8; Self::CHECKSUM_LEN],
}

impl Pointer {
    /// A pointer's length in octets.
    pub const LEN: usize = 48;
    /// A checksum's length in octets.
    pub const CHECKSUM_LEN: usize = 32;

    /// The pointer to a block whose checksum isn't known yet.
    pub const fn unwritten(address: u64, birth: u64) -> Self {
        Self {
            address,
            birth,
            checksum: [0; Self::CHECKSUM_LEN],
        }
    }

    /// The pointer's octets.
    pub fn octets(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        put(&mut out, 0, &self.address.to_be_bytes());
        put(&mut out, 8, &self.birth.to_be_bytes());
        put(&mut out, 16, &self.checksum);
        out
    }

    /// The pointer with these octets, whatever it names.
    pub fn from_octets(octets: &[u8; Self::LEN]) -> Self {
        Self {
            address: u64_at(octets, 0),
            birth: u64_at(octets, 8),
            checksum: array(octets, 16),
        }
    }

    /// Checks what a pointer in a block of `generation` can be: to a data
    /// block, born no later than the block that names it.
    pub fn check(&self, generation: u64) -> Result<(), Refusal> {
        if !is_data_address(self.address) {
            return Err(Refusal::Pointer);
        }
        if self.birth == 0 || self.birth > generation {
            return Err(Refusal::Generation);
        }
        Ok(())
    }

    /// Checks that the block is one of `volume`'s.
    pub fn check_volume(&self, volume: &Volume) -> Result<(), Refusal> {
        if self.address >= volume.blocks {
            return Err(Refusal::Pointer);
        }
        Ok(())
    }

    /// Checks that `page` is the page this points to: the one of `owner`
    /// at `offset`.
    pub fn check_page(
        &self,
        volume: &Uuid,
        owner: &ObjectId,
        offset: u64,
        page: &[u8; BLOCK_SIZE],
    ) -> Result<(), Refusal> {
        if page_checksum(volume, owner, offset, self.birth, page) != self.checksum {
            return Err(Refusal::Checksum);
        }
        Ok(())
    }
}

/// The checksum of a tree node.
pub fn node_checksum(node: &[u8; BLOCK_SIZE]) -> [u8; Pointer::CHECKSUM_LEN] {
    let mut h = Sha3_256::new();
    h.update(node);
    h.finalize()
}

/// The checksum of the page of `owner` at `offset`, written in generation
/// `birth`.
pub fn page_checksum(
    volume: &Uuid,
    owner: &ObjectId,
    offset: u64,
    birth: u64,
    page: &[u8; BLOCK_SIZE],
) -> [u8; Pointer::CHECKSUM_LEN] {
    let mut h = Sha3_256::new();
    h.update(DATA_DOMAIN);
    h.update(volume.as_octets());
    h.update(owner.as_octets());
    h.update(&offset.to_be_bytes());
    h.update(&birth.to_be_bytes());
    h.update(page);
    h.finalize()
}
