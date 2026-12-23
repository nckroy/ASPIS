// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a block is encrypted (ADR 0077, rules 5 and 10; ADR 0003, rule 4).
//!
//! Every page, tree node, log block and the private part of a root record is
//! encrypted and authenticated by the volume's key. There is no other form.
//!
//! ```text
//! number    = prefix (12 random octets) || count (u32)
//! block key = SHA3-256( "aspis-store-key1" || volume key || number || address (u64) )
//! sealed    = ChaCha20-Poly1305( block key, nonce of 12 zeros, associated data, octets )
//!
//! on the disk = number XOR the first 16 octets of
//!               SHA3-256( "aspis-store-msk1" || volume key || address (u64) || tag )
//! ```
//!
//! - **The nonce is zero because each block key is used once.** So all that
//!   has to hold is that no number is given twice ([`numbers`]).
//! - **A number is never on the disk in the open.** It would show in what
//!   order blocks were written, and which belong together. A pointer has it
//!   as it is, inside an encrypted node. A block that carries its own number
//!   has it masked, beside its tag.
//! - **The address of a block is in its key too.** If a number were ever
//!   given twice after all, that would do harm only where both blocks went
//!   to one address.
//! - **The stack below keeps traces of the volume's key.** SHA3-256 leaves the
//!   key that it hashed there, and nothing here overwrites it: that would be
//!   16 KiB for each block. The store relies on its process isolation (ADR
//!   0069, rule 5), so a copy of its memory counts as the key.
//!
//! What is bound to each kind of block, as its associated data:
//!
//! | Block | Associated data |
//! |---|---|
//! | page | `aspis-store-data`, the volume's UUID, the object's ID, the offset (u64), the birth (u64) |
//! | tree node | `aspis-store-node`, the UUID, the address (u64) |
//! | log block | `aspis-store-log1`, the UUID, the chain before it (32), the address, the base and the index (u64 each) |
//! | root record | `aspis-store-root`, SHA3-256 of the record's open octets |
//! | zeros at a new log's head | `aspis-store-wipe`, the UUID, the address (u64) |
//!
//! **One function seals,** `Sealer::seal`, and it alone takes a number.

use core::fmt;

use aspis_crypto::{aead::ChaCha20Poly1305Key, hash::Sha3_256};
use zeroize::Zeroize;

use crate::{
    Error, KEY_LEN,
    format::{
        Refusal,
        octets::{array, put},
    },
};

pub mod numbers;

use numbers::{NUMBER_LEN, Numbers, Source};

/// A tag's length in octets.
pub const TAG_LEN: usize = 16;

const NONCE: [u8; 12] = [0; 12];
const BLOCK_KEY: &[u8; 16] = b"aspis-store-key1";
const MASK: &[u8; 16] = b"aspis-store-msk1";
const CLAIM: &[u8; 16] = b"aspis-store-clm1";
const KEY_ID: &[u8; 16] = b"aspis-store-kid1";

/// What a block was sealed with: its number, and the tag that came of it.
/// Whoever knows it from a block that was opened can check the block that it
/// is of.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Seal {
    /// The number.
    pub number: [u8; NUMBER_LEN],
    /// The tag.
    pub tag: [u8; TAG_LEN],
}

/// It prints neither: a number shows when a block was written.
impl fmt::Debug for Seal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seal(..)")
    }
}

impl Seal {
    /// A seal's length in octets.
    pub const LEN: usize = NUMBER_LEN + TAG_LEN;
    /// The seal of a block that isn't sealed yet.
    pub const NONE: Self = Self {
        number: [0; NUMBER_LEN],
        tag: [0; TAG_LEN],
    };

    /// The octets that a pointer has: the number, and the tag.
    pub fn octets(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        put(&mut out, 0, &self.number);
        put(&mut out, NUMBER_LEN, &self.tag);
        out
    }

    /// The seal of these octets.
    pub fn from_octets(octets: &[u8; Self::LEN]) -> Self {
        Self {
            number: array(octets, 0),
            tag: array(octets, NUMBER_LEN),
        }
    }

    /// The octets that the block at `address` carries itself: the number,
    /// masked, and the tag.
    pub fn masked(&self, key: &[u8; KEY_LEN], address: u64) -> [u8; Self::LEN] {
        Self {
            number: mask(key, address, &self.tag, &self.number),
            tag: self.tag,
        }
        .octets()
    }

    /// The seal that the block at `address` carries. Any octets give one.
    pub fn unmasked(key: &[u8; KEY_LEN], address: u64, octets: &[u8; Self::LEN]) -> Self {
        let there = Self::from_octets(octets);
        Self {
            number: mask(key, address, &there.tag, &there.number),
            tag: there.tag,
        }
    }
}

/// SHA3-256 of a label, the volume's key, and these parts, whose lengths are
/// each label's own.
fn derive(label: &[u8; 16], key: &[u8; KEY_LEN], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(label);
    h.update(key);
    for part in parts {
        h.update(part);
    }
    h.finalize()
}

/// Masks a number, or takes the mask off.
fn mask(
    key: &[u8; KEY_LEN],
    address: u64,
    tag: &[u8; TAG_LEN],
    number: &[u8; NUMBER_LEN],
) -> [u8; NUMBER_LEN] {
    let mut out = array(&derive(MASK, key, &[&address.to_be_bytes(), tag]), 0);
    for (to, from) in out.iter_mut().zip(number) {
        *to ^= from;
    }
    out
}

/// The key's ID, which says of a root record what key it is of.
pub fn key_id(key: &[u8; KEY_LEN]) -> [u8; 32] {
    derive(KEY_ID, key, &[])
}

/// What a log block begins with, by which a block that a crash tore is told
/// from one that was there before the log. Without the key nobody can tell
/// that it is one.
pub fn claim(key: &[u8; KEY_LEN], address: u64, base: u64, index: u64) -> [u8; 16] {
    let parts = [address, base, index].map(u64::to_be_bytes);
    array(&derive(CLAIM, key, &[parts.as_flattened()]), 0)
}

fn cipher(key: &[u8; KEY_LEN], number: &[u8; NUMBER_LEN], address: u64) -> ChaCha20Poly1305Key {
    let mut block = derive(BLOCK_KEY, key, &[number, &address.to_be_bytes()]);
    let cipher = ChaCha20Poly1305Key::from_bytes(&block);
    block.zeroize();
    cipher
}

/// Opens the octets of the block at `address` in place. `Checksum` if they
/// aren't what `seal` is of, with this associated data, and then they are
/// zeros.
pub fn open(
    key: &[u8; KEY_LEN],
    seal: &Seal,
    address: u64,
    bound: &[u8],
    octets: &mut [u8],
) -> Result<(), Refusal> {
    let opened = cipher(key, &seal.number, address).open_in_place(&NONCE, bound, octets, &seal.tag);
    opened.map_err(|_| Refusal::Checksum)
}

/// What seals: the volume's key, and the numbers.
pub(crate) struct Sealer<'a, S: Source> {
    pub(crate) key: &'a [u8; KEY_LEN],
    pub(crate) numbers: &'a mut Numbers<S>,
}

impl<S: Source> Sealer<'_, S> {
    /// Encrypts the octets of the block at `address` in place, under a
    /// number of their own. After an error they are as they were, and
    /// nothing may be written.
    pub(crate) fn seal(
        &mut self,
        address: u64,
        bound: &[u8],
        octets: &mut [u8],
    ) -> Result<Seal, Error> {
        let number = self.numbers.next()?;
        let sealed = cipher(self.key, &number, address).seal_in_place(&NONCE, bound, octets);
        // Only an input of 256 GiB is too long.
        let tag = sealed.map_err(|_| Error::Corrupt)?;
        #[cfg(feature = "testing")]
        crate::testing::ledger::note(&number, address, &tag);
        Ok(Seal { number, tag })
    }
}

/// The associated data of a kind of block: its label, the volume's UUID and
/// the parts, `N` octets in all.
pub(crate) fn bound<const N: usize>(label: &[u8; 16], parts: &[&[u8]]) -> [u8; N] {
    let mut out = [0; N];
    put(&mut out, 0, label);
    let mut at = label.len();
    for part in parts {
        put(&mut out, at, part);
        at += part.len();
    }
    debug_assert_eq!(at, N);
    out
}
