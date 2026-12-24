// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the network server's threads do, over the kernel that
//! [`aspis_session::Kernel`] stands for (C29).
//!
//! | Thread | Its part | Whom it waits for |
//! |---|---|---|
//! | The engine's | [`Engine::turn`]: one message, what came from the network, and what follows | Nobody: its thread receives |
//! | A worker's | [`Worker::run`]: one [`Job`](crate::calls::Job) | A manager of this node, or the engine |
//! | The main one | [`Nodes`]: the service of `aspis.rpc.peers/1` | The engine, for [`ENGINE_ANSWERS`] at most |
//!
//! **The program is another's.** Who starts the threads, how a job and its
//! result go from one to the other ([`Outside`]), and where their slots and
//! their memory come from, isn't settled here.
//!
//! # Badges of the engine's endpoint
//!
//! Those from [`FIRST_BADGE`](crate::calls::FIRST_BADGE) on are proxies.
//! Below it are the process's own:
//!
//! - [`ASKS`]: the main thread and the workers *call* with an [`Ask`], and
//!   the engine answers within the turn.
//! - Any other, such as [`WAKES`]: a one-way message of a thread that has
//!   something for the engine. What it says doesn't matter.
//!
//! The engine sends to none of them and waits, so none can hold it up.
//!
//! # Whose slots
//!
//! No two threads share an [`aspis_session::Space`]. A capability that goes
//! from one to the other stays in its slot until the taker has moved it to
//! one of its own ([`Local::adopt`](crate::calls::Local::adopt)).

mod ask;
mod engine;
mod nodes;
mod worker;

pub use ask::Ask;
pub use engine::{Engine, Hands, Outside, Parts, REPLIES, Rooms};
pub use nodes::{First, Nodes};
pub use worker::{SLOTS, Worker};

use crate::peers::limits::SECOND;

/// The badge of the other threads' questions.
pub const ASKS: u64 = 1;
/// A badge for whatever only wakes the engine.
pub const WAKES: u64 = 2;

/// How long another thread waits for the engine, which answers in its next
/// turn.
pub const ENGINE_ANSWERS: u64 = SECOND;

/// What one turn takes of each, at most.
pub mod turn {
    /// Datagrams that came.
    pub const IN: usize = 16;
    /// Datagrams to send.
    pub const OUT: usize = 16;
    /// Answers to the engine's questions.
    pub const ANSWERS: usize = 8;
    /// Results of workers.
    pub const RESULTS: usize = 8;
}
