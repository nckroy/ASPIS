// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Pointers, which check the block they name (ADR 0077, rule 5).
//!
//! | Octets | Field |
//! |---|---|
//! | 0–7 | the block's address, u64 |
//! | 8–15 | its birth: the generation it was written in, u64, at least 1 |
//! | 16–31 | the number that it was sealed with ([`seal`](mod@crate::seal)) |
//! | 32–47 | its tag |
//!
//! A tree node says inside what address, generation and level it is of. A
//! page has no room to say so: all of its 4,096 octets are the object's. So
//! this is bound to it, its associated data:
//!
//! | Octets | What |
//! |---|---|
//! | 0–15 | `aspis-store-data` |
//! | 16–31 | the volume's UUID |
//! | 32–63 | the object's ID |
//! | 64–71 | the page's offset, u64 |
//! | 72–79 | the birth, u64 |

use aspis_object_id::{ObjectId, Uuid};

use super::{
    Refusal, Volume, is_data_address,
    octets::{array, put, u64_at},
};
use crate::{
    BLOCK_SIZE, Error, KEY_LEN,
    seal::{self, Seal, Sealer, numbers::Source},
};

/// What begins a page's associated data.
const DATA_DOMAIN: &[u8; 16] = b"aspis-store-data";

/// A pointer to a block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pointer {
    /// The block's address.
    pub address: u64,
    /// The generation it was written in.
    pub birth: u64,
    /// What it was sealed with.
    pub seal: Seal,
}

impl Pointer {
    /// A pointer's length in octets.
    pub const LEN: usize = 48;

    /// The pointer to a block that isn't sealed yet.
    pub const fn unwritten(address: u64, birth: u64) -> Self {
        Self {
            address,
            birth,
            seal: Seal::NONE,
        }
    }

    /// The pointer's octets.
    pub fn octets(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        put(&mut out, 0, &self.address.to_be_bytes());
        put(&mut out, 8, &self.birth.to_be_bytes());
        put(&mut out, 16, &self.seal.octets());
        out
    }

    /// The pointer with these octets, whatever it names.
    pub fn from_octets(octets: &[u8; Self::LEN]) -> Self {
        Self {
            address: u64_at(octets, 0),
            birth: u64_at(octets, 8),
            seal: Seal::from_octets(&array(octets, 16)),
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

    /// Opens `page`, which was read from the pointer's address, in place, if
    /// it is the page of `owner` at `offset`. If it isn't, it is zeros after.
    pub fn open_page(
        &self,
        key: &[u8; KEY_LEN],
        volume: &Uuid,
        owner: &ObjectId,
        offset: u64,
        page: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), Refusal> {
        let bound = bound(volume, owner, offset, self.birth);
        seal::open(key, &self.seal, self.address, &bound, page)
    }
}

/// Seals the page of `owner` at `offset`, written in generation `birth` to
/// `address`, in place, and gives the pointer to it.
pub(crate) fn seal_page<S: Source>(
    sealer: &mut Sealer<'_, S>,
    volume: &Uuid,
    (owner, offset): (&ObjectId, u64),
    (address, birth): (u64, u64),
    page: &mut [u8; BLOCK_SIZE],
) -> Result<Pointer, Error> {
    let bound = bound(volume, owner, offset, birth);
    let seal = sealer.seal(address, &bound, page)?;
    Ok(Pointer {
        address,
        birth,
        seal,
    })
}

/// What is bound to a page.
fn bound(volume: &Uuid, owner: &ObjectId, offset: u64, birth: u64) -> [u8; 80] {
    let (offset, birth) = (offset.to_be_bytes(), birth.to_be_bytes());
    let parts = [&volume.octets()[..], owner.as_octets(), &offset, &birth];
    seal::bound(DATA_DOMAIN, &parts)
}
