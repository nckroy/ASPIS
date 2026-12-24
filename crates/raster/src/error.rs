// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use core::fmt;

/// Why something wasn't made or drawn. Nothing is changed when a call
/// answers one of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A result doesn't fit its number.
    Overflow,
    /// A width, a height, a radius or a stroke is below zero.
    Negative,
    /// The path would have more than [`MAX_PIECES`](crate::MAX_PIECES)
    /// pieces.
    TooManyPieces,
    /// A piece came before the path's first `move_to`.
    NoStart,
    /// A stroke that needs a real stroker: an oval corner, or a line along
    /// neither axis.
    Unsupported,
    /// The buffer is too short for the picture or the mask that it should
    /// hold, or a side is over [`MAX_SIDE`](crate::MAX_SIDE).
    Shape,
    /// The heap has no room.
    NoMemory,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Overflow => "a number is too large",
            Self::Negative => "a length is below zero",
            Self::TooManyPieces => "a path has too many pieces",
            Self::NoStart => "a path doesn't start with a move",
            Self::Unsupported => "this stroke isn't supported",
            Self::Shape => "a buffer doesn't fit its picture",
            Self::NoMemory => "no memory",
        })
    }
}

impl core::error::Error for Error {}
