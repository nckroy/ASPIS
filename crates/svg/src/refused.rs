// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use crate::Handle;

/// A limit of one document's ([`limits`](crate::limits)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Bound {
    Elements,
    /// How deep elements lie in each other.
    Levels,
    /// Octets of text, of one element or of all.
    Text,
    /// Pieces of paths, of one or of all.
    Pieces,
    /// Rules of the style sheet.
    Rules,
    /// Elements times rules of the style sheet.
    Styled,
    /// Classes of one element or of one rule.
    Classes,
    /// Elements that a batch's moves take along to a deeper level.
    Moved,
    /// The work to draw the document from nothing.
    Work,
    /// Lists of font families, or names in one of them.
    Families,
    /// Different families, sizes, weights and scales of text.
    Faces,
}

/// What is wrong with an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Problem {
    /// Octets that are no operation.
    Malformed,
    NoSuchElement,
    ElementExists,
    /// The kind of element has no such attribute, no text or no such child,
    /// the root can't be made, moved or removed, or an element that shows a
    /// surface isn't in the root document.
    NotAllowed,
    /// Such as a width below zero, or a path that doesn't start with a move.
    BadValue,
    /// An element would lie in itself.
    Loop,
    /// SVG has it, and ASPIS doesn't yet: a stroke that needs a stroker.
    Unsupported,
    /// A shape reaches past the document's numbers.
    TooLarge,
}

/// Why a document doesn't take a batch. It is then as it was before.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refused {
    /// It would go past a limit.
    Over { bound: Bound, maximum: u64, at: u32 },
    /// An operation is wrong, or an element is, once all are done.
    Bad {
        problem: Problem,
        at: u32,
        /// The element that it is about.
        element: Option<Handle>,
    },
    /// It would take more memory than the caller gave room for.
    Memory { room: usize, at: u32 },
}

impl Refused {
    /// Where in the batch: the operation's place as the batch counts
    /// ([`Batch`](crate::Batch)), or the batch's end for what is only seen
    /// when all operations are done.
    pub const fn at(&self) -> u32 {
        match *self {
            Self::Over { at, .. } | Self::Bad { at, .. } | Self::Memory { at, .. } => at,
        }
    }
}

/// Why one operation isn't done, before its place is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Over(Bound, usize),
    Bad(Problem),
    Memory,
}

impl From<Problem> for Fault {
    fn from(problem: Problem) -> Self {
        Self::Bad(problem)
    }
}

/// An element's shape that the drawing library can't make.
impl From<aspis_raster::Error> for Problem {
    fn from(e: aspis_raster::Error) -> Self {
        match e {
            aspis_raster::Error::Unsupported => Self::Unsupported,
            aspis_raster::Error::Negative | aspis_raster::Error::NoStart => Self::BadValue,
            // The others aren't met: a path's pieces are counted before, and
            // no buffer is given.
            _ => Self::TooLarge,
        }
    }
}
