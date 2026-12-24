// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clock, and what is done between two looks at it.

use core::time::Duration;

use crate::cost::QUESTION;

/// What runs without a look at the clock. **None has a proven bound.** Each is
/// measured at its limits, and the supervisor's check for life ends a process
/// that hangs in one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Piece {
    /// Reading a request.
    Read,
    /// The principals, groups and entities of one question.
    Entities,
    /// Asking Cedar about one static policy.
    Static,
    /// Walking the grants of one object, with their chains.
    Grants,
    /// Comparing two templates, which loads both.
    Compare,
    /// Loading one template.
    Load,
    /// Asking Cedar about one template.
    Ask,
    /// Going over [`SEARCHED`](crate::cost::SEARCHED) principals.
    Search,
}

/// The clock and the caller, as a call sees them. The program gives its own, by
/// the node's count, and a test a model of one.
pub trait Look {
    /// The time since some moment that stays the same during a call.
    fn now(&self) -> Duration;

    /// When the caller stops waiting, by the same clock.
    fn deadline(&self) -> Option<Duration>;

    /// A piece begins. For whoever counts them.
    fn begins(&self, _: Piece) {}

    /// How long one question alone may take. **Only the boot test of the
    /// largest one has another,** which has to see its end on any machine.
    fn question(&self) -> Duration {
        QUESTION
    }
}

/// The time is up: the call's own, or the caller's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Over;

/// One call, and how long it may take.
pub(crate) struct Turn<'l> {
    look: &'l dyn Look,
    began: Duration,
    most: Duration,
}

impl<'l> Turn<'l> {
    /// Begins now.
    pub(crate) fn new(look: &'l dyn Look, most: Duration) -> Self {
        let began = look.now();
        Self { look, began, most }
    }

    /// The call turned out to be of another kind. It began when it began.
    pub(crate) fn may_take(&mut self, most: Duration) {
        self.most = most;
    }

    /// Looks at the clock, **before each piece and after the last one**. So
    /// what took too long is never an answer.
    pub(crate) fn look(&self) -> Result<(), Over> {
        let now = self.look.now();
        let in_time = now.saturating_sub(self.began) <= self.most;
        let is_awaited = self.look.deadline().is_none_or(|end| now < end);
        if in_time && is_awaited {
            Ok(())
        } else {
            Err(Over)
        }
    }

    /// Looks at the clock, and begins a piece.
    pub(crate) fn begin(&self, piece: Piece) -> Result<(), Over> {
        self.look()?;
        self.look.begins(piece);
        Ok(())
    }

    /// Whether more than this has passed.
    pub(crate) fn has_taken(&self, more_than: Duration) -> bool {
        self.look.now().saturating_sub(self.began) > more_than
    }
}
