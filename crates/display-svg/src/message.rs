// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the two halves tell each other.
//!
//! Each half has an [`Outbox`]. The program takes messages from it, in order,
//! and hands them to the other half when that has time. Neither half ever
//! waits for the other.
//!
//! **Both outboxes are bounded by the limits.** A surface's place is used again
//! only once the drawing side has said that the old one is gone, so what is
//! told about one place is told once, or waits for an answer, or is a state
//! whose newer value takes the older one's place in the queue.

use alloc::{collections::VecDeque, vec::Vec};
use core::fmt;

use zeroize::Zeroize;

use crate::{
    document::{Bound, Cursor, Fixed, Handle, Problem, Refused, Size, Width},
    kind::Kind,
    limits::SURFACES,
};

/// What a client sent, which may be somebody's words. Its `Debug` says only how
/// long it is, and its memory is wiped before it is given back, wherever it is
/// dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Words(pub Vec<u8>);

impl Drop for Words {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Words {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} octets", self.0.len())
    }
}

/// A question to `measure`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub style: u32,
    /// UTF-8.
    pub text: Words,
    pub at: Option<Fixed>,
}

/// What the desk tells the studio.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToStudio {
    Create {
        surface: u64,
        client: u32,
        kind: Kind,
        size: Size,
    },
    /// The studio answers [`ToDesk::Gone`].
    Close {
        surface: u64,
    },
    Resize {
        surface: u64,
        size: Size,
    },
    /// The studio answers [`ToDesk::Changed`]. Until then no other comes for
    /// the surface.
    Change {
        surface: u64,
        number: u64,
        batch: Words,
    },
    /// The studio answers [`ToDesk::Measured`], as for a change.
    Measure {
        surface: u64,
        number: u64,
        question: Question,
    },
    /// From now on frames are of this epoch, and show clients' surfaces or
    /// don't. What was begun before is dropped. The studio makes a new frame
    /// even if nothing else has changed, and answers with
    /// [`ToDesk::PadShown`] once one shows the pad with every change that came
    /// before this.
    Show {
        epoch: u64,
        clients: bool,
    },
    /// The text cursor is at this place of this surface, which gets the keys, or
    /// there is none.
    Cursor(Option<(u64, Cursor)>),
    /// What is at this place of the screen? The studio answers
    /// [`ToDesk::Hit`]. Until then no other comes.
    Hit {
        ticket: u64,
        x: Fixed,
        y: Fixed,
    },
}

/// What a batch would go past.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// The batch itself is too long.
    Batch,
    /// The octets of all documents of the client.
    ClientMemory,
    /// Those of all clients' documents, beyond what is set aside.
    SharedMemory,
    Document(Bound),
}

/// Why a batch changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unchanged {
    Over { limit: Limit, maximum: u64 },
    Bad { problem: Problem, at: u32 },
}

impl From<Refused> for Unchanged {
    fn from(r: Refused) -> Unchanged {
        match r {
            Refused::Over { bound, maximum } => Unchanged::Over {
                limit: Limit::Document(bound),
                maximum,
            },
            Refused::Bad { problem, at } => Unchanged::Bad { problem, at },
        }
    }
}

/// What a person pointed at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Under {
    pub surface: u64,
    /// The place in that surface.
    pub x: Fixed,
    pub y: Fixed,
    pub element: Option<Handle>,
}

/// What the studio tells the desk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToDesk {
    /// The surface's document is gone, and its place is free.
    Gone { surface: u64 },
    Changed {
        surface: u64,
        number: u64,
        answer: Result<(), Unchanged>,
    },
    Measured {
        surface: u64,
        number: u64,
        width: Width,
    },
    /// The newest change of the surface that the last frame shows.
    Shown { surface: u64, change: u64 },
    /// In how many frames the surface's budget ended before its picture was
    /// done.
    Overrun { surface: u64, frames: u64 },
    /// Whether the root document's last picture shows the surface.
    Placed { surface: u64, placed: bool },
    /// A frame that was begun in this epoch shows this pad, and the root
    /// document around it, both whole and with all changes that the studio has.
    PadShown { surface: u64, epoch: u64 },
    /// None if there is no root document.
    Hit { ticket: u64, under: Option<Under> },
}

/// A message about a surface, for an [`Outbox`].
pub trait Message {
    /// Most messages that can wait at one time.
    const MOST: usize;
    /// Which surface it is about.
    fn surface(&self) -> Option<u64>;
    /// Whether it says the same as `older`, only newer.
    fn replaces(&self, older: &Self) -> bool;
}

impl Message for ToStudio {
    // A place's create, close, resize, change and measure, one hit test, the
    // newest epoch and the text cursor.
    const MOST: usize = 5 * SURFACES + 3;

    fn surface(&self) -> Option<u64> {
        match *self {
            ToStudio::Create { surface, .. }
            | ToStudio::Close { surface }
            | ToStudio::Resize { surface, .. }
            | ToStudio::Change { surface, .. }
            | ToStudio::Measure { surface, .. } => Some(surface),
            ToStudio::Hit { .. } | ToStudio::Show { .. } | ToStudio::Cursor(_) => None,
        }
    }

    fn replaces(&self, older: &Self) -> bool {
        matches!(
            (self, older),
            (ToStudio::Resize { surface: a, .. }, ToStudio::Resize { surface: b, .. }) if a == b
        ) || matches!(
            (self, older),
            (ToStudio::Show { .. }, ToStudio::Show { .. })
                | (ToStudio::Cursor(_), ToStudio::Cursor(_))
        )
    }
}

impl Message for ToDesk {
    // A place's gone, changed, measured, shown, overrun and placed, one hit
    // test, and the newest pad.
    const MOST: usize = 6 * SURFACES + 2;

    fn surface(&self) -> Option<u64> {
        match *self {
            ToDesk::Gone { surface }
            | ToDesk::Changed { surface, .. }
            | ToDesk::Measured { surface, .. }
            | ToDesk::Shown { surface, .. }
            | ToDesk::Overrun { surface, .. }
            | ToDesk::Placed { surface, .. }
            | ToDesk::PadShown { surface, .. } => Some(surface),
            ToDesk::Hit { .. } => None,
        }
    }

    fn replaces(&self, older: &Self) -> bool {
        matches!(
            (self, older),
            (ToDesk::Shown { surface: a, .. }, ToDesk::Shown { surface: b, .. })
            | (ToDesk::Overrun { surface: a, .. }, ToDesk::Overrun { surface: b, .. })
            | (ToDesk::Placed { surface: a, .. }, ToDesk::Placed { surface: b, .. }) if a == b
        ) || matches!(
            (self, older),
            (ToDesk::PadShown { .. }, ToDesk::PadShown { .. })
        )
    }
}

/// Messages that wait to be taken, at most [`Message::MOST`]. Its memory is
/// taken when it is made.
#[derive(Debug)]
pub(crate) struct Outbox<M>(VecDeque<M>);

impl<M: Message> Outbox<M> {
    pub(crate) fn new() -> Self {
        Outbox(VecDeque::with_capacity(M::MOST))
    }

    /// Adds a message behind all others. One that it replaces is taken back:
    /// what was said between the two still comes before it.
    pub(crate) fn push(&mut self, m: M) {
        self.0.retain(|o| !m.replaces(o));
        debug_assert!(self.0.len() < M::MOST, "the limits allow no more");
        self.0.push_back(m);
    }

    /// Takes back all that waits about a surface.
    pub(crate) fn forget(&mut self, surface: u64) {
        self.0.retain(|m| m.surface() != Some(surface));
    }

    pub(crate) fn pop(&mut self) -> Option<M> {
        self.0.pop_front()
    }
}
