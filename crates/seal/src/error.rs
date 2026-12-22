// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The crate's one error type.

use core::fmt;

/// Why something was refused. It carries no data, so nothing secret can
/// leak through it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A format or page version that isn't known, or a page that isn't one.
    Format,
    /// A method of sealing that isn't known.
    Method,
    /// A cost out of bounds.
    Cost,
    /// Zeros where a random value belongs.
    Zero,
    /// Octets that are too few or too many.
    Length,
    /// The key is wrong, or something was changed.
    Refused,
    /// The memory for a derivation can't be had.
    OutOfMemory,
    /// The page has no next envelope, so its data key can't be replaced.
    NoNext,
}

impl From<aspis_crypto::Error> for Error {
    fn from(e: aspis_crypto::Error) -> Self {
        match e {
            aspis_crypto::Error::OutOfMemory => Self::OutOfMemory,
            aspis_crypto::Error::Length | aspis_crypto::Error::OutputLength => Self::Length,
            _ => Self::Refused,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Format => "unknown format",
            Self::Method => "unknown method of sealing",
            Self::Cost => "cost out of bounds",
            Self::Zero => "zeros where a random value belongs",
            Self::Length => "wrong length",
            Self::Refused => "wrong key, or changed octets",
            Self::OutOfMemory => "not enough memory",
            Self::NoNext => "no next envelope",
        })
    }
}

impl core::error::Error for Error {}
