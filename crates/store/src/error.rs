// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the store's calls refuse, and why.
//!
//! [`Error`] is what a caller of the store sees. Why a block was refused
//! is [`Refusal`], which the codecs give.

use core::fmt;

use crate::{device::IoError, format::Refusal};

/// Why a call to the store failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// An object with this ID exists.
    Exists,
    /// No object has this ID, or another manager made it.
    NoSuchObject,
    /// An argument is outside what the call takes.
    Invalid,
    /// The offset is past the object's size.
    PastEnd,
    /// The volume can't reserve the space (ADR 0077, rule 6).
    NoSpace,
    /// The device failed to read a block.
    Media,
    /// A block doesn't open: it isn't the one its pointer names, or somebody
    /// changed it (ADR 0077, rule 5).
    Checksum,
    /// A block opens, and its contents aren't right.
    Corrupt,
    /// The volume is of a version, or has a feature, that this code
    /// doesn't know (ADR 0077, rule 10).
    Unsupported,
    /// An earlier failure stopped the volume from taking changes until it
    /// is mounted again.
    Offline,
    /// The counter table has no row for this authority.
    NoAuthority,
    /// The authority's counter has no numbers left.
    Exhausted,
    /// The counter table has no room for another authority.
    Full,
    /// The volume has another key than the one that was given. Nothing was
    /// written.
    WrongKey,
    /// The volume is older than the witness says that this computer left it.
    /// Nothing was written.
    Older,
    /// There is no number to seal the next block with: the [`Source`] gave
    /// none, or said to stop.
    ///
    /// [`Source`]: crate::Source
    NoNumber,
}

impl Error {
    /// Every error, in declaration order.
    pub const ALL: [Self; 16] = [
        Self::Exists,
        Self::NoSuchObject,
        Self::Invalid,
        Self::PastEnd,
        Self::NoSpace,
        Self::Media,
        Self::Checksum,
        Self::Corrupt,
        Self::Unsupported,
        Self::Offline,
        Self::NoAuthority,
        Self::Exhausted,
        Self::Full,
        Self::WrongKey,
        Self::Older,
        Self::NoNumber,
    ];

    /// The error's name, for logs, tests and the fuzz gate's kinds.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Exists => "exists",
            Self::NoSuchObject => "no-such-object",
            Self::Invalid => "invalid",
            Self::PastEnd => "past-end",
            Self::NoSpace => "no-space",
            Self::Media => "media",
            Self::Checksum => "checksum",
            Self::Corrupt => "corrupt",
            Self::Unsupported => "unsupported",
            Self::Offline => "offline",
            Self::NoAuthority => "no-authority",
            Self::Exhausted => "exhausted",
            Self::Full => "full",
            Self::WrongKey => "wrong-key",
            Self::Older => "older",
            Self::NoNumber => "no-number",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl From<IoError> for Error {
    fn from(_: IoError) -> Self {
        Self::Media
    }
}

impl From<Refusal> for Error {
    fn from(why: Refusal) -> Self {
        match why {
            Refusal::Checksum => Self::Checksum,
            Refusal::Unsupported => Self::Unsupported,
            _ => Self::Corrupt,
        }
    }
}
