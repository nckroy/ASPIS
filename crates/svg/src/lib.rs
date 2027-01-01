// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's SVG document (C44a, step S2): a tree of elements that a client
//! changes by batches of operations.
//!
//! [`Document`] is one document, [`Op`] what a client can say, and [`limits`]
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

extern crate alloc;
#[cfg(test)]
extern crate std;

mod damage;
mod document;
mod faces;
mod hit;
mod layer;
pub mod limits;
mod list;
mod memory;
mod octets;
mod op;
mod paint;
mod props;
mod refused;
mod scroll;
mod settle;
mod shape;
mod style;
mod table;
#[cfg(feature = "testing")]
pub mod testing;
mod text;
pub mod work;

pub use damage::Damage;
pub use document::{Document, Drawn, Look, Placed, Prepared, Price, Size};
pub use hit::{Hit, Inside};
pub use list::{Items, List, One};
pub use op::{
    Attribute, Batch, Display, Families, FontFamily, Generic, Handle, Ink, Kind, Name, Op, ROOT,
    Rule, Segment, Step, TextAnchor, ViewBox, Visibility, WhiteSpace,
};
pub use paint::{GROUND, Painted, Surfaces, Tools};
pub use refused::{Bound, Problem, Refused};
pub use scroll::{SEARCH, Scroll};
pub use shape::Shape;
pub use style::Style;
pub use text::{
    Ask, Came, Console, Face, Glyph, Glyphs, Letter, Letters, Line, Looks, Making, Pen, Stand,
    Width, measure,
};
