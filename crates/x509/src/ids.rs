// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Serial numbers and key identifiers (ADR 0083, rule 4).

use core::cmp::Ordering;
use core::fmt;

use aspis_crypto::composite;
use aspis_crypto::hash::sha3_256;

use crate::{DecodeError, Hex, NumberError};

/// The serial number of a certificate ASPIS issues: 16 octets, the top two
/// bits `01` and the other 126 random. It is positive and has one length, so
/// no CA has to share a counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Serial([u8; Serial::LEN]);

impl Serial {
    /// The length in octets.
    pub const LEN: usize = 16;

    /// The serial number made of `random`, fresh output of the entropy
    /// service (ADR 0021, rule 1). All zeros are refused, so a buffer from
    /// an unchecked entropy read can't pass.
    pub fn from_random(random: &[u8; Self::LEN]) -> Result<Self, NumberError> {
        if *random == [0; Self::LEN] {
            return Err(NumberError::Randomness);
        }
        let mut octets = *random;
        let [first, ..] = &mut octets;
        *first = (*first & 0x3f) | 0x40;
        Ok(Self(octets))
    }

    /// The 16 octets, big-endian.
    pub const fn octets(&self) -> [u8; Self::LEN] {
        self.0
    }
}

/// Any serial number a certificate may carry: positive, and at most 20
/// octets (RFC 5280, section 4.1.2.2). Its order is the numbers'.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SerialNumber {
    /// The INTEGER's octets at the front, zeros after.
    octets: [u8; SerialNumber::MAX_LEN],
    len: u8,
}

impl SerialNumber {
    /// The most octets of the INTEGER's value.
    pub const MAX_LEN: usize = 20;

    /// The number whose DER INTEGER has the value `content`, which the
    /// strict decoder has found to be in its shortest form.
    pub(crate) fn from_content(content: &[u8]) -> Result<Self, DecodeError> {
        let positive = match content {
            [] | [0] => false,
            [first, ..] => first & 0x80 == 0,
        };
        let mut octets = [0; Self::MAX_LEN];
        let (Some(front), Ok(len), true) = (
            octets.get_mut(..content.len()),
            u8::try_from(content.len()),
            positive,
        ) else {
            return Err(DecodeError::Serial);
        };
        front.copy_from_slice(content);
        Ok(Self { octets, len })
    }

    /// The octets of the DER INTEGER's value: big-endian, with a leading
    /// zero octet where the top bit would be set.
    pub fn as_octets(&self) -> &[u8] {
        // `len` is at most MAX_LEN, so this never falls back.
        self.octets
            .get(..usize::from(self.len))
            .unwrap_or(&self.octets)
    }
}

impl From<Serial> for SerialNumber {
    fn from(serial: Serial) -> Self {
        let mut octets = [0; Self::MAX_LEN];
        for (to, from) in octets.iter_mut().zip(serial.0) {
            *to = from;
        }
        Self {
            octets,
            len: Serial::LEN as u8,
        }
    }
}

impl Ord for SerialNumber {
    /// Both are positive and in their shortest form, so the longer one is
    /// the greater.
    fn cmp(&self, other: &Self) -> Ordering {
        (self.len, &self.octets).cmp(&(other.len, &other.octets))
    }
}

impl PartialOrd for SerialNumber {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SerialNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Hex(self.as_octets()).fmt(f)
    }
}

impl fmt::Debug for SerialNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SerialNumber({self})")
    }
}

/// A key identifier: the first 160 bits of SHA3-256 over the composite
/// public key's octets.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId([u8; KeyId::LEN]);

impl KeyId {
    /// The length in octets.
    pub const LEN: usize = 20;

    /// The identifier of the key with these octets.
    pub fn of(key: &[u8; composite::PUBLIC_KEY_LEN]) -> Self {
        let mut id = [0; Self::LEN];
        for (to, from) in id.iter_mut().zip(sha3_256(key)) {
            *to = from;
        }
        Self(id)
    }

    /// The identifier with these octets, which a structure claims, if there
    /// are 20.
    pub(crate) fn from_octets(octets: &[u8]) -> Option<Self> {
        octets.try_into().ok().map(Self)
    }

    /// The 20 octets.
    pub const fn as_octets(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Hex(&self.0).fmt(f)
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}
