// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Models for the crate's tests. It needs std, and panics when what it is
//! asked to do would be a fault in a real process.
//!
//! - [`driver`]: a disk with a cache that loses writes, and its driver, by
//!   the rules of `aspis.block`.
//! - [`session`]: a session with that driver, as a [`BlockSession`]: one
//!   that ends, is taken over or goes unanswered at any request.
//!
//! [`BlockSession`]: crate::disk::BlockSession

pub mod driver;
pub mod session;

pub use driver::{Driver, Said, Trouble};
pub use session::{Hit, Session};
