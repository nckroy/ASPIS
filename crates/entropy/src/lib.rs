// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entropy service's logic, tested on the host (ADR 0076; ADR 0021).
//!
//! - [`limits`]: every number, with where it comes from;
//! - [`source`]: what a source can be, and what each earns;
//! - [`health`]: the health tests, one set for each source;
//! - [`pool`]: what the sources gave, and its two credits;
//! - [`service`]: [`Entropy`], the whole service but for its messages;
//! - [`feeder`]: [`Feeder`], the loop of a source;
//! - `hook`: the seed hook of test builds, behind the feature `hook`.
//!
//! The service's program, `programs/entropy-service`, has one thread that
//! owns an [`Entropy`]. It turns each message into one call, and does what
//! the call asks for through [`Outside`]. Nothing here waits, reads a clock,
//! allocates, or calls the kernel: the time, a source's kind and the count
//! of the restore eventcount are arguments.
//!
//! **What holds, whatever the sources and the clients do:**
//!
//! - no output before 384 credited bits, and none between a restore and the
//!   next reseed with 256 (`Entropy::root` is the only way to the
//!   generator);
//! - a source earns nothing before its start-up test has passed, and loses
//!   what it earned when a test fails;
//! - what a source sampled before a restore earns nothing after it;
//! - a due reseed never holds up output.
//!
//! **Secrets.** No type that holds one has `Debug`, and each clears itself
//! when it is dropped. What a caller hands in, or gets, is the caller's to
//! clear.

#![cfg_attr(not(feature = "testing"), no_std)]
#![forbid(unsafe_code)]

pub mod feeder;
mod generator;
pub mod health;
#[cfg(feature = "hook")]
pub mod hook;
pub mod limits;
pub mod pool;
pub mod service;
pub mod source;

#[cfg(feature = "testing")]
pub mod fuzz;
#[cfg(feature = "testing")]
pub mod model;
#[cfg(test)]
mod unit;

pub use feeder::{Answer, Feeder, Next};
pub use service::{Entropy, Outside, Refusal, Refused, Seed, Signal, Status, Waits};
pub use source::{Kind, SourceStatus, State};
