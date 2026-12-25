// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's SVG document (C44a, step S2): a tree of elements that a client
//! changes by batches of operations.
//!
//! [`Op`] is what a client can say, and [`limits`]
//! what a document may hold. What is here follows SVG 2, or it isn't here: an
//! operation outside of it is refused with a typed error.
//!
//! It knows nothing of messages, sessions or processes, and calls no kernel.
//! No input makes it panic, and no walk is a recursion.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]
#![expect(dead_code, reason = "the document comes with a later commit")]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod batch;
pub mod limits;
mod list;
mod memory;
mod octets;
mod op;
mod props;
mod refused;
mod shape;
mod style;
mod text;
pub mod work;

pub use list::{Items, List};
pub use octets::Packed;
pub use op::{
    Attribute, Batch, Display, FontFamily, Handle, Ink, Kind, Name, Op, ROOT, Rule, Segment, Step,
    TextAnchor, ViewBox, Visibility, WhiteSpace,
};
pub use refused::{Bound, Problem, Refused};
pub use style::Style;
pub use text::{Console, Face, Letters, Width, measure};
