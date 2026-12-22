// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What ASPIS's object managers share (ADR 0079, rule 7), beside the call
//! runtime of `aspis-call`. Two parts, neither of which knows the other:
//!
//! - [`registry`] answers `aspis.base/1`: what an object is, and which
//!   interfaces it serves.
//! - [`feed`] answers `aspis.collection/1`: a page of a collection, and the
//!   changes since a position.
//!
//! The crate keeps no objects and no rows. A manager has its own table or
//! index, and keeps a [`feed::History`] for each collection. It gives the
//! feed all rows of a collection, or only those that an answer can hold. The
//! rows of one answer, at most 16, are in memory together.
//!
//! It makes no kernel call and allocates nothing. What it needs of the
//! kernel is behind [`feed::Signal`].

#![no_std]
#![forbid(unsafe_code)]

pub mod feed;
pub mod registry;
