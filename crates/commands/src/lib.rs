// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The commands of ASPIS's shell that ask a server (C87, step dm 5; ADR 0105),
//! and what runs a typed line of them.
//!
//! **A command is written as if it were a program of its own,** since it is to
//! become one. It reaches nothing of the shell's, and can't: this crate doesn't
//! depend on any shell.
//!
//! - `world`: what a command gets from whoever runs it.
//! - `run`: the order in which a line runs, and how it ends.
//! - `path`: paths as they were typed.
//! - `find`: the names that a completion offers.
//! - `commands`: the commands themselves.
//! - `sentences`, `limits`: what they say, and what they wait and hold.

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

pub mod commands;
pub mod find;
pub mod limits;
pub mod path;
pub mod run;
pub mod sentences;
pub mod text;
pub mod world;
