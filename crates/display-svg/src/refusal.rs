// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Why the server says no.

use aspis_interfaces::aspis::{
    screen::v1::{
        errors::{Error as ScreenError, detail as screen},
        types::LimitKind as ScreenLimit,
    },
    surface::v1::{
        errors::{Error as SurfaceError, detail as surface},
        types::{LimitKind, OperationsProblem},
    },
};

use crate::{
    document::{Bound, Problem},
    limits::{MADE, OF_ONE_KIND, SIDE},
    message::{Limit, Unchanged},
};

/// The errors of `aspis.surface`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoSuchSurface,
    /// Nothing was taken. After so many nanoseconds it may be; 0 if nobody can
    /// say.
    Later {
        after: u64,
    },
    /// It was taken, and has no answer yet.
    Checking,
    /// The next one that is right.
    WrongNumber {
        next: u64,
    },
    Unchanged(Unchanged),
}

/// What the window manager went past.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TooMany {
    Surfaces,
    /// Roots, or pads.
    OfThisKind,
    /// The width or the height, which is 0 or more than [`SIDE`].
    Side,
    /// The pixels of all windows together, or of the pad, which may have so
    /// many.
    Pixels {
        most: u32,
    },
}

/// The errors of `aspis.screen` that this crate answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotDone {
    NotTheWindowManager,
    NoSuchSurface,
    OverLimit(TooMany),
    /// An old surface's place isn't free yet.
    Later,
    NoSuchKindHere,
    /// The keys may not go there without a press of the attention key.
    AttentionFirst,
    NoSuchLayout,
    BadChords,
}

impl TooMany {
    pub fn maximum(self) -> u32 {
        match self {
            TooMany::Surfaces => MADE as u32,
            TooMany::OfThisKind => OF_ONE_KIND as u32,
            TooMany::Side => SIDE,
            TooMany::Pixels { most } => most,
        }
    }
}

impl From<Limit> for LimitKind {
    fn from(l: Limit) -> Self {
        match l {
            Limit::Batch => LimitKind::BATCH,
            Limit::ClientMemory => LimitKind::CLIENT_MEMORY,
            Limit::SharedMemory => LimitKind::SHARED_MEMORY,
            Limit::Document(Bound::Elements) => LimitKind::ELEMENTS,
            Limit::Document(Bound::Levels) => LimitKind::LEVELS,
            Limit::Document(Bound::Text) => LimitKind::TEXT,
            Limit::Document(Bound::Pieces) => LimitKind::PIECES,
            Limit::Document(Bound::Rules) => LimitKind::RULES,
            Limit::Document(Bound::Styled) => LimitKind::STYLED,
            Limit::Document(Bound::Classes) => LimitKind::CLASSES,
            Limit::Document(Bound::Moved) => LimitKind::MOVED,
            Limit::Document(Bound::Work) => LimitKind::WORK,
            Limit::Document(Bound::Families) => LimitKind::FAMILIES,
            Limit::Document(Bound::Faces) => LimitKind::FACES,
            // A new one needs a word here and in the interface.
            Limit::Document(_) => {
                debug_assert!(false, "{l:?} has no word");
                LimitKind::WORK
            }
        }
    }
}

fn word(p: Problem) -> OperationsProblem {
    match p {
        Problem::Malformed => OperationsProblem::MALFORMED,
        Problem::NoSuchElement => OperationsProblem::NO_SUCH_ELEMENT,
        Problem::ElementExists => OperationsProblem::ELEMENT_EXISTS,
        Problem::NotAllowed => OperationsProblem::NOT_ALLOWED,
        Problem::BadValue => OperationsProblem::BAD_VALUE,
        Problem::Loop => OperationsProblem::LOOP,
        Problem::Unsupported => OperationsProblem::UNSUPPORTED,
        Problem::TooLarge => OperationsProblem::TOO_LARGE,
        // As above.
        _ => {
            debug_assert!(false, "{p:?} has no word");
            OperationsProblem::NOT_ALLOWED
        }
    }
}

impl From<Unchanged> for SurfaceError<'_> {
    fn from(u: Unchanged) -> Self {
        let unknown_ = Default::default();
        match u {
            Unchanged::Over { limit, maximum } => SurfaceError::OverLimit(surface::OverLimit {
                limit: limit.into(),
                maximum,
                unknown_,
            }),
            Unchanged::Bad { problem, at } => SurfaceError::BadOperations(surface::BadOperations {
                problem: word(problem),
                at,
                unknown_,
            }),
        }
    }
}

impl From<Refusal> for SurfaceError<'_> {
    fn from(r: Refusal) -> Self {
        let unknown_ = Default::default();
        match r {
            Refusal::NoSuchSurface => {
                SurfaceError::NoSuchSurface(surface::NoSuchSurface { unknown_ })
            }
            Refusal::Later { after } => SurfaceError::Later(surface::Later {
                after_nanoseconds: after,
                unknown_,
            }),
            Refusal::Checking => SurfaceError::Checking(surface::Checking { unknown_ }),
            Refusal::WrongNumber { next } => {
                SurfaceError::WrongNumber(surface::WrongNumber { next, unknown_ })
            }
            Refusal::Unchanged(u) => u.into(),
        }
    }
}

impl From<NotDone> for ScreenError<'_> {
    fn from(n: NotDone) -> Self {
        let unknown_ = Default::default();
        match n {
            NotDone::NotTheWindowManager => {
                ScreenError::NotTheWindowManager(screen::NotTheWindowManager { unknown_ })
            }
            NotDone::NoSuchSurface => {
                ScreenError::NoSuchSurface(screen::NoSuchSurface { unknown_ })
            }
            NotDone::OverLimit(what) => ScreenError::OverLimit(screen::OverLimit {
                limit: match what {
                    TooMany::Surfaces => ScreenLimit::SURFACES,
                    TooMany::OfThisKind => ScreenLimit::OF_THIS_KIND,
                    TooMany::Side => ScreenLimit::SIDE,
                    TooMany::Pixels { .. } => ScreenLimit::PIXELS,
                },
                maximum: what.maximum(),
                unknown_,
            }),
            NotDone::Later => ScreenError::Later(screen::Later { unknown_ }),
            NotDone::NoSuchKindHere => {
                ScreenError::NoSuchKindHere(screen::NoSuchKindHere { unknown_ })
            }
            NotDone::AttentionFirst => {
                ScreenError::AttentionFirst(screen::AttentionFirst { unknown_ })
            }
            NotDone::NoSuchLayout => ScreenError::NoSuchLayout(screen::NoSuchLayout { unknown_ }),
            NotDone::BadChords => ScreenError::BadChords(screen::BadChords { unknown_ }),
        }
    }
}
