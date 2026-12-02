// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The random field: octets 27–31 of an ID (ADR 0001; ADR 0070, rule 6).
//!
//! Every minted ID takes 40 bits of the entropy service's output, which
//! guard against a number reissued after an undetected restore (ADR
//! 0001, rule 5). Every reserved ID, and every node-authority ID below
//! 2^16, has the field 0 ([`Random::ZERO`]), so a well-known ID can be
//! computed from its authority and number alone. This crate draws no
//! randomness: the caller passes the octets in.

/// The 40-bit random field of an ID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Random([u8; Random::LEN]);

impl Random {
    /// The field's length in octets.
    pub const LEN: usize = 5;

    /// The field of every reserved and well-known ID (ADR 0070, rule 6).
    pub const ZERO: Random = Random([0; Self::LEN]);

    /// The field holding these octets. For a minted ID they must be fresh
    /// output of the entropy service (ADR 0021, rule 1).
    pub const fn from_octets(octets: [u8; Self::LEN]) -> Self {
        Self(octets)
    }

    /// The field's octets.
    pub const fn octets(&self) -> [u8; Self::LEN] {
        self.0
    }
}
