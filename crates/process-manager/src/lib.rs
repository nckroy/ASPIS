// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process manager's logic: it starts the programs of whoever is logged in, and
//! ends all of them with the logout (ADR 0113, proposed). No program runs it yet.
//!
//! # What it keeps
//!
//! 1. All programs of a login end with the logout. Nobody waits for that: neither dm
//!    nor the next person.
//! 2. Nothing of them is left: their jobs end, and with those their memory.
//! 3. A program that hangs stops nobody.
//! 4. If the process manager starts again, its programs are new, and the windows are
//!    dm's.
//! 5. No program is ever given up. Only the time between two starts grows, up to a
//!    minute.
//!
//! # Its parts
//!
//! - [`machine`]: the first thread's state. It is tested against a simple model of
//!   all that is [`outside`].
//! - [`ender`]: what the second thread does, which ends jobs.
//! - [`serve`]: what it is to its programs, `aspis.manager/1`.
//! - [`limits`]: every number.
#![no_std]
#![forbid(unsafe_code)]

pub mod ender;
pub mod limits;
pub mod machine;
pub mod outside;
pub mod serve;
