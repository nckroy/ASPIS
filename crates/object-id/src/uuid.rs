// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! UUIDs (RFC 9562), as ID authorities (ADR 0001, rule 3).
//!
//! Every authority is an RFC 9562 version 8 UUID, derived by hashing
//! (ADR 0070, rules 8 and 9). The reserved authority is the Max UUID
//! (rule 4), which isn't version 8, so no derivation can produce it. The
//! Nil UUID is no authority's.

use core::fmt;

/// A UUID's 16 octets, in RFC 9562's network order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uuid([u8; Uuid::LEN]);

impl Uuid {
    /// A UUID's length in octets.
    pub const LEN: usize = 16;
    /// The text form's length in characters (RFC 9562, section 4).
    pub const TEXT_LEN: usize = 36;

    /// The Nil UUID, all zeros (RFC 9562, section 5.9). No authority's.
    pub const NIL: Uuid = Uuid([0; Self::LEN]);
    /// The Max UUID, all ones (RFC 9562, section 5.10): the reserved
    /// authority (ADR 0070, rule 4).
    pub const MAX: Uuid = Uuid([0xff; Self::LEN]);

    /// The UUID with these octets.
    pub const fn from_octets(octets: [u8; Self::LEN]) -> Self {
        Self(octets)
    }

    /// The UUID's octets.
    pub const fn octets(&self) -> [u8; Self::LEN] {
        self.0
    }

    /// The UUID's octets, borrowed.
    pub const fn as_octets(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The version field: the high nibble of octet 6 (RFC 9562, section
    /// 4.2).
    pub const fn version(&self) -> u8 {
        self.0[6] >> 4
    }

    /// Whether the variant field is RFC 9562's, binary `10` in the top
    /// bits of octet 8 (section 4.1).
    pub const fn is_rfc9562_variant(&self) -> bool {
        self.0[8] & 0xc0 == 0x80
    }

    /// Whether this is an RFC 9562 version 8 UUID (section 5.8): the
    /// shape of every authority ASPIS derives. The Nil and Max UUIDs
    /// aren't.
    pub const fn is_v8(&self) -> bool {
        self.version() == 8 && self.is_rfc9562_variant()
    }

    /// The version 8 UUID made from 16 octets of a hash: octet 6 gets
    /// version 8 and octet 8 RFC 9562's variant, and the other 122 bits
    /// are the hash's (ADR 0070, rule 8; RFC 9562, section 5.8 and
    /// Appendix B.2).
    pub const fn v8_from_hash(hash: &[u8; Self::LEN]) -> Self {
        let mut o = *hash;
        o[6] = 0x80 | (o[6] & 0x0f);
        o[8] = 0x80 | (o[8] & 0x3f);
        Self(o)
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.to_text();
        // The text is ASCII, so this never fails. `pad` honors width,
        // fill and alignment.
        f.pad(core::str::from_utf8(&text).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uuid({self})")
    }
}
