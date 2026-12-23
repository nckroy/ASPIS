// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Models for the crate's tests. It needs std, and panics when what it is
//! asked to do would be a fault in a real process.
//!
//! - [`driver`]: a disk with a cache that loses writes, and its driver, by
//!   the rules of `aspis.block`.
//! - [`session`]: a session with that driver, as a [`BlockSession`]: one
//!   that ends, is taken over or goes unanswered at any request.
//! - [`outside`]: who fills the page with the volume's key, the entropy
//!   service with its signs, the process's clock and log, and memory for a
//!   volume.
//! - [`cache`]: the kernel's memory objects that a pager backs, and the
//!   clients that use them.
//! - [`whole`]: a server over a simulated disk and that cache, and what has
//!   to be true of each of its turns.
//! - [`reference`](mod@reference): what every object holds, committed and now.
//!
//! [`BlockSession`]: crate::disk::BlockSession

pub mod cache;
pub mod driver;
pub mod outside;
pub mod reference;
pub mod session;
pub mod whole;

pub use cache::{Cache, Memory, Not, Point};
pub use driver::{Driver, Said, Trouble};
pub use outside::{Asked, Outside, Page, Rooms};
pub use reference::Reference;
pub use session::{Hit, Session};
pub use whole::{Disk, Plain, Whole};
