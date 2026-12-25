// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The language in which a person types commands (C46, step dm 2; ADR 0105,
//! proposed): short names as on Apollo, options with `-`, and plain text
//! through pipes, as in `pst -s | fpat -x running`.
//!
//! It runs no command and calls no kernel. No line makes it panic, and none
//! makes it take more memory or time than its bounds say.
//!
//! No grammar in ABNF describes this language (ADR 0031): its record does, the
//! commands' table, and the list of example lines in `tests/lines.txt`, each
//! with what has to come of it.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod letters;
